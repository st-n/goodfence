"""In-process audit tripwire. Set GOODFENCE_TRIPWIRE=report to log violations without failing."""

import os
from pathlib import Path
try:
    import pwd
except ImportError:
    pwd = None
import re
import shutil
import socket
import subprocess
import sys
from types import SimpleNamespace

import pytest

_REAL_HOME = pwd.getpwuid(os.getuid()).pw_dir if pwd is not None else (os.environ.get("USERPROFILE") or os.environ.get("HOME") or "")
collect_ignore = (
    ["test_cache_concurrency.py", "test_gf091_s05_cache.py", "test_impact_local.py", "test_review_offline.py"]
    if os.name == "nt"
    else []
)
_GUARDED = (".config/goodfence", ".local/state/goodfence", ".gitconfig", ".config/git", ".ssh", ".codex", ".claude",
            ".gemini", ".agents", ".cursor", ".vscode", ".copilot", ".windsurf", ".codeium", ".cline",
            ".roo", ".opencode", ".config/opencode", ".zed", ".config/zed", ".aider", ".t3")
_SENTINEL = _GUARDED[:4]  # Paths goodfence could write; agent homes and `.ssh` churn under concurrent sessions.
_GUARD_ROOTS = tuple({os.path.join(fn(_REAL_HOME), p) for p in _GUARDED for fn in (os.path.abspath, os.path.realpath)})
_ALLOWED_EXE = frozenset({"git", "uv", "bash", "sh", "env", "script", "python", "python3", "openssl", "sleep",
                          *(f"python3.{n}" for n in range(11, 15))})
_DENIED_EXE = frozenset({"codex", "claude", "gemini", "agy", "gh", "curl", "wget", "npm", "node",
                         "cursor", "code", "windsurf", "opencode", "aider", "cline", "t3code"})
_LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})
_KEEP_ENV = frozenset({"GOODFENCE_STATE_DIR", "GOODFENCE_TRIPWIRE", "GOODFENCE_TEST_OFFLINE", "GOODFENCE_NATIVE_BIN"})
_PROVIDER_KEYS = frozenset({"OPENAI_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"})
_STATE = SimpleNamespace(mode="fail", armed=0, hits={}, temps=(), python=os.path.realpath(sys.executable), sentinel=())
TripwireError = type("TripwireError", (BaseException,), {"__doc__": "BaseException: `except Exception` can't swallow it."})


def _fs(value: object) -> str | None:
    return os.fsdecode(value) if isinstance(value, (str, bytes, os.PathLike)) else None


def _under(path: str | None, roots: tuple[str, ...], lexical: bool = True) -> bool:
    forms = (os.path.realpath(path), *([os.path.abspath(path)] if lexical else [])) if path else ()
    return any(form == root or form.startswith(root + os.sep) for form in forms for root in roots)


def _check_exe(exe: object, argv: object = (), env: object = None) -> str | None:
    name, dirs = _fs(exe) or "", os.get_exec_path(env)
    if os.sep not in name:  # Mirror execvpe on the child's PATH; a miss is benign only on an all-temp PATH.
        hermetic = all(_under(d, _STATE.temps) for d in dirs)
        name = shutil.which(name, path=os.pathsep.join(dirs)) or ("" if hermetic else name)
    real = os.path.realpath(name) if os.sep in name else name
    if not name or real == _STATE.python or (os.sep in name and _under(real, _STATE.temps, lexical=False)):
        return None
    if (base := os.path.basename(name)) not in _ALLOWED_EXE or {base, os.path.basename(real)} & _DENIED_EXE:
        return f"executable {name!r}"
    args = map(_fs, argv[1:] if base == "env" else ())
    for arg in args:
        if arg in ("-u", "-C", "--unset", "--chdir"):
            next(args, None)
        elif arg and arg != "--ignore-environment" and re.match(r"-(?:-.|[^-]*[SuCaf])", arg):
            return f"uninspectable env option {arg!r}"
        elif arg and not arg.startswith("-") and "=" not in arg:
            return _check_exe(arg, [arg, *args], env)
    return None


def _check_host(sock: object, host: object) -> str | None:
    host = "localhost" if host is None else _fs(host[0] if isinstance(host, tuple) and host else host)
    return None if host in _LOOPBACK or getattr(sock, "family", None) == socket.AF_UNIX else f"non-loopback host {host!r}"


_CHECKS = {  # Checks emit no audited event (no recursion). `os.open(dir_fd=...)` is judged by name only.
    "open": lambda a: f"real-home path {a[0]!r}" if _under(_fs(a[0]), _GUARD_ROOTS) else None,
    **dict.fromkeys(("socket.connect", "socket.sendto", "socket.sendmsg"), lambda a: _check_host(a[0], a[1])),
    **dict.fromkeys(("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo"),
                    lambda a: _check_host(None, a[0])),
    "subprocess.Popen": lambda a: _check_exe(a[0], a[1], a[3]),
    **dict.fromkeys(("os.exec", "os.posix_spawn"), lambda a: _check_exe(a[0], a[1], a[2])),
    "os.system": lambda a: f"shell string {a[0]!r} (unused by the suite; shells cannot be judged)",
}


def _audit(event: str, args: tuple) -> None:
    why = _CHECKS[event](args) if event in _CHECKS else None
    if why is not None:
        msg = f"goodfence-tripwire: {event}: {why}"
        if not _STATE.armed:
            _STATE.hits[msg] = _STATE.hits.get(msg, 0) + 1
        if _STATE.armed or _STATE.mode != "report":
            raise TripwireError(msg)


def _snapshot() -> tuple[tuple[str, int, int], ...]:
    tops = [os.path.join(_REAL_HOME, rel) for rel in _SENTINEL]
    paths = [*tops, *(os.path.join(d, f) for top in tops for d, ds, fs in os.walk(top) for f in (*ds, *fs))]
    return tuple(sorted((p, st.st_size, st.st_mtime_ns) for p in paths if os.path.lexists(p) for st in [os.lstat(p)]))


def _harden_process() -> None:
    """Own the process state a login shell, tmux, nohup or a CI runner may have left behind."""
    import platform, signal, tempfile
    os.umask(0o022)
    for name, leaf in (("RUSTUP_HOME", ".rustup"), ("CARGO_HOME", ".cargo")):  # rustup finds its toolchain through HOME
        if name not in os.environ and os.path.isdir(os.path.join(_REAL_HOME, leaf)):
            os.environ[name] = os.path.join(_REAL_HOME, leaf)
    for name in ("SIGHUP", "SIGINT", "SIGTERM", "SIGPIPE", "SIGQUIT", "SIGUSR1", "SIGUSR2"):
        sig = getattr(signal, name, None)
        if sig is not None and signal.getsignal(sig) == signal.SIG_IGN and name != "SIGPIPE":
            signal.signal(sig, signal.default_int_handler if name == "SIGINT" else signal.SIG_DFL)
    if hasattr(signal, "pthread_sigmask"):
        signal.pthread_sigmask(signal.SIG_SETMASK, ())
    for key in [k for k in os.environ if k.startswith("GIT_")]:
        del os.environ[key]
    os.environ.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    here = os.path.realpath(tempfile.gettempdir())
    while True:
        st = os.stat(here)
        if st.st_mode & 0o022 and not st.st_mode & 0o1000:
            raise pytest.UsageError(f"goodfence tests need a private temp root: {here} is group/world-writable (chmod go-w, or set TMPDIR)")
        if here == os.path.dirname(here):
            break
        here = os.path.dirname(here)
    platform.platform()  # xdist workers read this; prime the cache before the tripwire forbids `uname`


def pytest_configure(config: pytest.Config) -> None:
    _harden_process()
    _STATE.mode = "report" if os.environ.get("GOODFENCE_TRIPWIRE") == "report" else "fail"
    _STATE.sentinel = _snapshot()
    sys.addaudithook(_audit)  # Irremovable for the rest of this interpreter.


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    problems = [f"{msg} (x{n})" for msg, n in sorted(_STATE.hits.items())]
    current = _snapshot()
    if current != _STATE.sentinel:
        changed = sorted({row[0] for row in set(current) ^ set(_STATE.sentinel)})
        problems.append(f"goodfence-tripwire: real-home sentinel changed: {_SENTINEL} under {_REAL_HOME}: {changed[:5]}")
    for line in problems:
        print(f"\nTRIPWIRE {_STATE.mode.upper()}: {line}", file=sys.stderr)
    if problems and _STATE.mode != "report":
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.fixture
def tripwire():
    """While requested, hits always raise (even in report mode) and are not counted as session failures."""
    _STATE.armed += 1
    yield SimpleNamespace(error=TripwireError, real_home=_REAL_HOME)
    _STATE.armed -= 1  # pytest resumes generator fixtures after failing tests too.


def _set_home(mp: pytest.MonkeyPatch, home: Path) -> None:
    for key in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "T3CODE_HOME"):
        mp.delenv(key, raising=False)
    mp.setenv("HOME", str(home))
    mp.setenv("XDG_STATE_HOME", str(home / ".local/state"))
    mp.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    mp.setenv("XDG_CACHE_HOME", str(home / ".cache"))
    mp.setenv("XDG_DATA_HOME", str(home / ".local/share"))
    mp.setenv("GOODFENCE_STATE_DIR", str(home / ".local/state/goodfence"))


@pytest.fixture(scope="session", autouse=True)
def _session_hermetic_home(tmp_path_factory: pytest.TempPathFactory):
    """Isolate wider-scoped fixtures and workers between per-test HOME overrides."""
    with pytest.MonkeyPatch.context() as mp:
        for key, directory in (("RUSTUP_HOME", ".rustup"), ("CARGO_HOME", ".cargo")):
            mp.setenv(key, os.environ.get(key) or os.path.join(_REAL_HOME, directory))
        _set_home(mp, tmp_path_factory.mktemp("session_home"))
        yield


@pytest.fixture(scope="session")
def native_binary(tmp_path_factory: pytest.TempPathFactory) -> Path | None:
    """Stage the native Rust binary when built or pointed to by GOODFENCE_NATIVE_BIN; None in Python-only CI."""
    from tests._kit import find_native_binary

    found = find_native_binary()
    if found is None:
        return None
    dst = tmp_path_factory.mktemp("gf-native-bin") / found.name
    shutil.copy2(found, dst)
    dst.chmod(0o755)
    return dst


@pytest.fixture(scope="session")
def built_dist(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """Build wheel+sdist once. Declared tripwire exception: the `uv build` child may fetch hatchling."""
    dist_dir = tmp_path_factory.mktemp("dist")
    env = {**os.environ, **({"UV_OFFLINE": "1"} if os.environ.get("GOODFENCE_TEST_OFFLINE") == "1" else {})}
    done = subprocess.run(["uv", "build", "--out-dir", str(dist_dir)], cwd=str(Path(__file__).resolve().parent.parent),
                          capture_output=True, encoding="utf-8", errors="replace", env=env)
    assert done.returncode == 0, f"uv build ended with exit code {done.returncode}:\n{done.stderr}"
    wheels, sdists = sorted(dist_dir.glob("*.whl")), sorted(dist_dir.glob("*.tar.gz"))
    assert (len(wheels), len(sdists)) == (1, 1), f"Expected 1 wheel + 1 sdist, got {wheels + sdists}"
    return wheels[0], sdists[0]


@pytest.fixture(autouse=True)
def _hermetic_env(tmp_path: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fake HOME/XDG/git config; drop inherited GIT_* (superset of GIT_DIR & co), provider keys and GOODFENCE_*."""
    _STATE.temps = (os.path.realpath(tmp_path_factory.getbasetemp()),)
    for key in [k for k in os.environ if (k.startswith(("GIT_", "GOODFENCE_")) or k in _PROVIDER_KEYS) and k not in _KEEP_ENV]:
        monkeypatch.delenv(key)
    os.environ.pop("CI", None)
    os.environ["GOODFENCE_NO_CACHE"] = "1"
    home = (tmp_path / "_hermetic_home").resolve()
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    _set_home(monkeypatch, home)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def _parse_shard_spec(raw: str | None) -> tuple[int, int] | None:
    if not raw:
        return None
    parts = raw.split("/")
    if len(parts) != 2 or not all(part.isdigit() for part in parts):
        raise pytest.UsageError(
            f"Invalid GOODFENCE_PYTEST_SHARD={raw!r}; expected 'index/total' with 1 <= index <= total"
        )
    index, total = int(parts[0]), int(parts[1])
    if total < 1 or not (1 <= index <= total):
        raise pytest.UsageError(f"Invalid GOODFENCE_PYTEST_SHARD={raw!r}; expected 1 <= index <= total")
    return index, total


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Deterministically partition collected tests when GOODFENCE_PYTEST_SHARD=index/total is set."""
    spec = _parse_shard_spec(os.environ.get("GOODFENCE_PYTEST_SHARD"))
    if spec is None:
        return
    index, total = spec
    ordered = sorted(items, key=lambda item: item.nodeid)
    selected = [item for pos, item in enumerate(ordered) if pos % total == index - 1]
    deselected = [item for pos, item in enumerate(ordered) if pos % total != index - 1]
    if deselected:
        config.hook.pytest_deselected(items=deselected)
    items[:] = selected
