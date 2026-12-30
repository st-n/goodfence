"""Hermetic hygiene: a static AST scan of `tests/*.py` (R1-R6) plus runtime controls for the conftest tripwire.

R1 direct `os.environ`/`putenv`/`unsetenv` mutation outside `conftest.py` (use `monkeypatch`); R2 `Path.home()`/
`expanduser` evaluated at import time (before the autouse fixture fakes HOME); R3 home-directory literals (`~/x`,
or absolute paths under `/home` or `/Users`); R4 git argv with `--global`/`--system`; R5 `subprocess`/`os`
spawns with a denied literal argv[0]; R6 `urlopen`/`create_connection`/`HTTP(S)Connection` to a non-loopback literal.

Scope: the scan sees literals only; the in-process audit hook in `conftest.py` covers computed values but not
grandchildren of allowed executables (e.g. what a `git` hook or `uv build` spawns).
"""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import socket
import subprocess
from urllib.parse import urlsplit

import pytest

from tests.conftest import _DENIED_EXE, _LOOPBACK

TESTS_DIR = Path(__file__).resolve().parent
# Narrow, literal-exact allowlist: (file, rule, offending literal) -> why it is legitimate. Split literals here
# keep this module's own constants from matching R3.
ALLOWLIST = {
    ("test_impact_local.py", "R3", "~" + "/state"): "negative control: a `~`-prefixed XDG_STATE_HOME must be ignored",
    ("test_hermetic_hygiene.py", "R5", "curl"): "runtime control: the tripwire must refuse a real `curl`",
    ("test_hermetic_hygiene.py", "R6", "192.0.2.1"): "runtime control: the tripwire must refuse TEST-NET-1 egress",
}
_HOME_RE = re.compile(r"^~/|/(?:home|Users)/[^/\s]+/")  # Spelled so this source line does not match itself.
_ENV_MUTATORS = frozenset({"update", "setdefault", "pop", "popitem", "clear", "__setitem__", "__delitem__"})
_SPAWNERS = frozenset({"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput",
                       "system", "popen", "posix_spawn", "posix_spawnp", "execv", "execvp", "execve", "execvpe",
                       "execl", "execlp", "spawnv", "spawnvp"})


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return node.id if isinstance(node, ast.Name) else ""


def _is_environ(node: ast.AST) -> bool:
    return _dotted(node) in ("os.environ", "environ")


def _str(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _strs(nodes: list[ast.expr]) -> list[str]:
    flat = [e for n in nodes for e in (n.elts if isinstance(n, (ast.List, ast.Tuple)) else [n])]
    return [s for s in map(_str, flat) if s is not None]


def _import_time_nodes(tree: ast.Module) -> list[ast.AST]:
    """Nodes evaluated at import: module/class bodies, decorators and defaults, but not function bodies."""
    out: list[ast.AST] = []
    stack: list[ast.AST] = list(tree.body)
    while stack:
        node = stack.pop()
        out.append(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stack.extend([*node.decorator_list, *node.args.defaults, *(d for d in node.args.kw_defaults if d)])
        elif not isinstance(node, ast.Lambda):
            stack.extend(ast.iter_child_nodes(node))
    return out


def _spawn_argv0(call: ast.Call) -> str | None:
    if _dotted(call.func).rsplit(".", 1)[-1] not in _SPAWNERS:
        return None
    first = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "args"), None)
    if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
        first = first.elts[0]
    text = _str(first)
    return os.path.basename(text.split()[0]) if text and text.split() else None


def _egress_host(call: ast.Call) -> str | None:
    func, arg = _dotted(call.func).rsplit(".", 1)[-1], call.args[0] if call.args else None
    if func in ("urlopen", "Request") and _str(arg) is not None:
        return urlsplit(_str(arg)).hostname or ""
    if func == "create_connection" and isinstance(arg, ast.Tuple) and arg.elts:
        return _str(arg.elts[0])
    return _str(arg) if func in ("HTTPConnection", "HTTPSConnection") else None


def scan(source: str, filename: str) -> list[tuple[str, int, str]]:
    """Returns sorted `(rule, line, literal)` hygiene violations for one test module's source."""
    tree = ast.parse(source, filename=filename)
    hits: set[tuple[str, int, str]] = set()
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if filename != "conftest.py":
            targets = getattr(node, "targets", None) or [getattr(node, "target", None)]
            if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Delete)) and any(
                isinstance(t, ast.Subscript) and _is_environ(t.value) for t in targets
            ):
                hits.add(("R1", line, "os.environ[...]"))
            if isinstance(node, ast.Call) and (
                (isinstance(node.func, ast.Attribute) and node.func.attr in _ENV_MUTATORS and _is_environ(node.func.value))
                or _dotted(node.func).rsplit(".", 1)[-1] in ("putenv", "unsetenv")
            ):
                hits.add(("R1", line, _dotted(node.func)))
        text = _str(node)
        if text is not None and (_HOME_RE.search(text)):
            hits.add(("R3", line, text))
        if isinstance(node, (ast.List, ast.Tuple, ast.Call)):
            parts = _strs(node.elts) if not isinstance(node, ast.Call) else _strs(node.args)
            gitish = "git" in {os.path.basename(p) for p in parts} or "git" in _dotted(getattr(node, "func", node)).lower()
            for flag in {"--global", "--system"} & set(parts):
                if gitish or "config" in parts:
                    hits.add(("R4", line, flag))
        if isinstance(node, ast.Call):
            argv0 = _spawn_argv0(node)
            if argv0 in _DENIED_EXE:
                hits.add(("R5", line, argv0))
            host = _egress_host(node)
            if host is not None and host not in _LOOPBACK:
                hits.add(("R6", line, host))
    for node in _import_time_nodes(tree):
        if isinstance(node, ast.Call) and _dotted(node.func).rsplit(".", 1)[-1] in ("home", "expanduser"):
            hits.add(("R2", node.lineno, _dotted(node.func)))
    return sorted(hits)


def test_real_tests_tree_is_hygienic_and_allowlist_is_live() -> None:
    found = {(path.name, rule, text): line for path in sorted(TESTS_DIR.glob("*.py"))
             for rule, line, text in scan(path.read_text(encoding="utf-8"), path.name)}
    assert sorted(key for key in found if key not in ALLOWLIST) == []
    assert sorted(key for key in ALLOWLIST if key not in found) == [], "stale allowlist entries"


@pytest.mark.parametrize(("rule", "source"), [
    ("R1", "import os\nos.environ['HOME'] = '/tmp/x'\n"),
    ("R1", "import os\nos.environ.update(HOME='/tmp/x')\n"),
    ("R1", "import os\nos.environ.setdefault('GIT_DIR', 'x')\n"),
    ("R1", "import os\nos.putenv('HOME', '/tmp/x')\n"),
    ("R1", "import os\nos.unsetenv('HOME')\n"),
    ("R1", "import os\ndef f():\n    del os.environ['HOME']\n"),
    ("R2", "from pathlib import Path\nCFG = Path.home() / '.config'\n"),
    ("R2", "import os\nclass C:\n    p = os.path.expanduser('~')\n"),
    ("R2", "from pathlib import Path\ndef f(p=Path.home()):\n    return p\n"),
    ("R3", "p = '~/.config/goodfence'\n"),
    ("R3", "p = '/ho' 'me/alice/.ssh/id_ed25519'\n"),  # Split so this module's own literal stays clean.
    ("R3", "p = '/Us' 'ers/bob/.gitconfig'\n"),
    ("R4", "git_run(root, 'config', '--global', 'user.name', 'x')\n"),
    ("R4", "import subprocess\nsubprocess.run(['git', 'config', '--system', 'core.x', 'y'])\n"),
    ("R5", "import subprocess\nsubprocess.run(['curl', 'https://x'])\n"),
    ("R5", "import subprocess\nsubprocess.Popen(args=('/usr/local/bin/codex', 'exec'))\n"),
    ("R5", "import os\nos.system('gh pr list')\n"),
    ("R6", "from urllib.request import urlopen\nurlopen('https://example.com/x')\n"),
    ("R6", "import socket\nsocket.create_connection(('192.0.2.1', 443))\n"),
    ("R6", "import http.client\nhttp.client.HTTPSConnection('api.example.com')\n"),
])
def test_negative_controls_fire(rule: str, source: str) -> None:
    assert rule in {hit[0] for hit in scan(source, "synthetic_test.py")}


def test_clean_equivalents_do_not_fire() -> None:
    source = (
        "import os, socket, subprocess\nfrom pathlib import Path\nfrom urllib.request import urlopen\n"
        "def test_x(monkeypatch, tmp_path):\n"
        "    monkeypatch.setenv('HOME', str(tmp_path))\n    cfg = Path.home() / '.config'\n"
        "    os.path.expanduser('~')\n    subprocess.run(['git', 'config', 'user.name', 'x'])\n"
        "    urlopen('http://127.0.0.1:8080/x')\n    socket.create_connection(('localhost', 9))\n"
        "    p = 'relative/~/x'\n"
    )
    assert scan(source, "synthetic_test.py") == []
    assert scan("import os\nos.environ['X'] = '1'\n", "conftest.py") == []


def test_runtime_tripwire_refuses_non_loopback_socket_before_connect(tripwire) -> None:
    with pytest.raises(tripwire.error, match="non-loopback host '192.0.2.1'"):
        socket.create_connection(("192.0.2.1", 9), timeout=0.5)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        with pytest.raises(tripwire.error, match="socket.connect"):
            sock.connect(("192.0.2.1", 9))
        with pytest.raises(OSError):
            sock.getpeername()  # Never connected: the hook fired before the syscall.
    with pytest.raises(tripwire.error, match="socket.getaddrinfo"):
        socket.getaddrinfo("example.invalid", 443)
    with pytest.raises(tripwire.error, match="socket.gethostbyname"):
        socket.gethostbyname("example.invalid")
    with pytest.raises(tripwire.error, match="socket.gethostbyaddr"):
        socket.gethostbyaddr("192.0.2.1")
    with pytest.raises(tripwire.error, match="socket.getnameinfo"):
        socket.getnameinfo(("192.0.2.1", 9), socket.NI_NUMERICHOST)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        with pytest.raises(tripwire.error, match="socket.sendmsg"):
            sock.sendmsg([b""], [], 0, ("192.0.2.1", 9))


@pytest.mark.parametrize("rel", [".config/goodfence/__tripwire_probe__", ".local/state/goodfence/__probe__",
                                 ".gitconfig", ".config/git/config", ".ssh/__probe__", ".codex/__probe__",
                                 ".claude/__probe__", ".gemini/__probe__"])
def test_runtime_tripwire_refuses_real_home_paths_before_open(tripwire, tmp_path: Path, rel: str) -> None:
    target = os.path.join(tripwire.real_home, rel)
    with pytest.raises(tripwire.error, match="real-home path"):
        open(target, "rb")  # Read-only probe; the hook fires before the syscall.
    with pytest.raises(tripwire.error, match="real-home path"):
        os.open(target, os.O_RDONLY)
    link = tmp_path / "innocent"
    link.symlink_to(target)  # Creating the link does not touch the target.
    with pytest.raises(tripwire.error, match="real-home path"):
        link.read_bytes()
    assert Path.home() != Path(tripwire.real_home)


@pytest.mark.parametrize("args", [
    ("env",), ("-u", "git"), ("-C", "/tmp"), ("--unset", "git"), ("--chdir", "/tmp"), ("env", "-u", "git"),
])
def test_runtime_tripwire_checks_wrapped_commands(tripwire, args) -> None:
    with pytest.raises(tripwire.error, match="executable .*curl"):
        subprocess.run(["env", *args, "curl"], check=False)


@pytest.mark.parametrize("args", [
    ("-S", "curl --version"), ("--split-string", "curl --version"), ("--split-string=curl",),
    ("-iS", "curl"), ("-iu", "git", "curl"), ("--unknown",), ("-a", "git"), ("-f", "git"),
])
def test_runtime_tripwire_refuses_ambiguous_env_options(tripwire, args) -> None:
    with pytest.raises(tripwire.error, match="env option"):
        subprocess.run(["env", *args], check=False)


def test_runtime_tripwire_limits_fake_executables_to_session(tripwire, tmp_path_factory) -> None:
    outside = tmp_path_factory.getbasetemp().parent / "not-a-test-stub"
    with pytest.raises(tripwire.error, match="executable"):
        subprocess.run([outside], check=False)


def test_runtime_tripwire_refuses_denied_executables_before_exec(tripwire, tmp_path: Path) -> None:
    with pytest.raises(tripwire.error, match="executable"):
        subprocess.run(["curl"], check=False)
    for argv in (["/usr/bin/wget", "-q"], ["env", "FOO=1", "gh", "pr"], ["npx-not-allowlisted"], ["node", "-e", "1"]):
        with pytest.raises(tripwire.error, match="executable"):
            subprocess.run(argv, check=False)
        with pytest.raises(tripwire.error, match="os.system: shell string"):
            os.system(" ".join(argv))
    stub = tmp_path / "bin" / "codex"
    stub.parent.mkdir()
    stub.write_text("#!/bin/sh\nexit 7\n")
    stub.chmod(0o700)
    assert subprocess.run([str(stub)], check=False).returncode == 7  # Temp-resident fakes stay allowed.
    assert subprocess.run([stub.name], check=False, env={"PATH": str(stub.parent)}).returncode == 7
    git = subprocess.run(["git", "config", "--get", "user.name"], cwd=tmp_path, check=False, capture_output=True, text=True)
    assert git.returncode == 1 and git.stdout == ""  # Hermetic: no real global or system identity leaks in.


def test_hermetic_env_strips_inherited_git_provider_and_goodfence_knobs() -> None:
    leaked = [k for k in os.environ if k.startswith("GIT_") and k != "GIT_CONFIG_NOSYSTEM"]
    leaked += [k for k in ("OPENAI_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY")
               if k in os.environ]
    leaked += [k for k in os.environ if k.startswith("GOODFENCE_")
               and k not in ("GOODFENCE_STATE_DIR", "GOODFENCE_TRIPWIRE", "GOODFENCE_TEST_OFFLINE", "GOODFENCE_NO_CACHE")]
    assert leaked == []
    assert "CI" not in os.environ
    assert os.environ["GOODFENCE_NO_CACHE"] == "1"
    home = Path(os.environ["HOME"])
    assert os.environ["XDG_CONFIG_HOME"] == str(home / ".config") and os.environ["GIT_CONFIG_NOSYSTEM"] == "1"
    assert Path(os.environ["GOODFENCE_STATE_DIR"]).is_relative_to(home)


def test_pytest_shard_partition_is_exact_and_validates_specs(monkeypatch: pytest.MonkeyPatch) -> None:
    import tests.conftest as conftest

    fake_items = [type("FakeItem", (), {"nodeid": f"tests/t_{i:02d}.py::test_{j}"})() for i in range(5) for j in range(3)]
    shuffled = list(reversed(fake_items))
    seen: list[str] = []
    for shard in range(1, 5):
        items = list(shuffled)
        deselected: list[object] = []
        cfg = type("FakeCfg", (), {"hook": type("FakeHook", (), {"pytest_deselected": staticmethod(lambda items: deselected.extend(items))})()})()
        monkeypatch.setenv("GOODFENCE_PYTEST_SHARD", f"{shard}/4")
        conftest.pytest_collection_modifyitems(cfg, items)
        assert len(items) + len(deselected) == len(fake_items)
        seen.extend(item.nodeid for item in items)
    assert sorted(seen) == sorted(item.nodeid for item in fake_items)
    assert len(seen) == len(set(seen))
    for bad in ("0/4", "5/4", "1/0", "abc", "1/2/3", "-1/4"):
        monkeypatch.setenv("GOODFENCE_PYTEST_SHARD", bad)
        with pytest.raises(pytest.UsageError, match="GOODFENCE_PYTEST_SHARD"):
            conftest.pytest_collection_modifyitems(cfg, list(fake_items))
