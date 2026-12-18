"""Private native builds for the Next-Gen integration tests."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]


RUN = os.environ.get("PYTEST_XDIST_TESTRUNUID") or secrets.token_hex(16)  # one nonce per pytest run, same in every worker


class BuildShareError(AssertionError):
    """Always a test failure, never a skip or a fallback to rust/target."""


def identity(root: Path, *, kind: str, profile: str, features: tuple[str, ...], flags: tuple[str, ...], epoch: int,
             transform: str = "", env: dict | None = None) -> str:
    h = hashlib.sha256()
    def add(*parts: bytes) -> None:
        for p in parts:
            h.update(len(p).to_bytes(8, "big") + p)
    for top in ("rust", "packaging/native"):
        for d, dirs, files in os.walk(root / top):
            dirs[:] = sorted(x for x in dirs if x not in ("target", "__pycache__"))
            for name in sorted(files):
                p = Path(d) / name
                st = p.lstat()
                if not stat.S_ISREG(st.st_mode):
                    raise BuildShareError(f"non-regular build input: {p}")
                add(p.relative_to(root).as_posix().encode(), b"x" if st.st_mode & 0o100 else b"-", p.read_bytes())
    # A child interpreter asks the toolchain: the tripwire forbids rustc/cargo inside the test process.
    ask = "import subprocess as s; [print(s.check_output(c, text=True)) for c in (['rustc', '-vV'], ['cargo', '-V'])]"
    add(subprocess.run([sys.executable, "-I", "-S", "-c", ask], check=True, capture_output=True, env=env).stdout)
    add(kind.encode(), profile.encode(), *(f.encode() for f in sorted(features)), b"|", *(f.encode() for f in flags), str(epoch).encode(), transform.encode())
    return h.hexdigest()


@contextmanager
def _locked(path: Path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if sys.platform == "win32":
            import msvcrt, time
            while True:
                try:
                    msvcrt.locking(fd, msvcrt.LK_LOCK, 1); break
                except OSError:
                    time.sleep(0.2)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or (sys.platform != "win32" and (st.st_uid != os.getuid() or st.st_mode & 0o077)):
        raise BuildShareError(f"build share directory is not private: {path}")
    return path


def shared_build(shared_root: Path, kind: str, ident: str, make, run: str = RUN) -> dict:
    """make(outdir) -> {"path": file under outdir, ...}. Exactly one call per run; a failure fails every consumer."""
    home = _private_dir(_private_dir(_private_dir(shared_root) / run) / f"{kind}-{ident[:24]}")
    with _locked(home / "lock"):
        done = home / "receipt.json"
        if not done.exists():
            out = _private_dir(home / "out")
            doc = {"schema": 1, "run": run, "kind": kind, "identity": ident}
            try:
                got = dict(make(out))
                art = Path(got.pop("path")).resolve(strict=True)
                raw = art.read_bytes()
                doc |= {"status": "ok", "rel": art.relative_to(out.resolve()).as_posix(), "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "extra": got}
            except Exception as exc:
                doc |= {"status": "failed", "error": f"{type(exc).__name__}: {exc}"[:4000]}
            tmp = home / "receipt.tmp"
            with open(tmp, "x", encoding="utf-8") as f:
                json.dump(doc, f, sort_keys=True); f.flush(); os.fsync(f.fileno())
            os.replace(tmp, done)
        doc = json.loads(done.read_text(encoding="utf-8"))
    want = {"schema": 1, "run": run, "kind": kind, "identity": ident}
    if {k: doc.get(k) for k in want} != want:
        raise BuildShareError("receipt belongs to another run, kind or build identity")
    if doc.get("status") != "ok":
        raise BuildShareError(f"shared {kind} build failed: {doc.get('error')}")
    return doc | {"out": str(home / "out")}


def private_copy(doc: dict, dest_dir: Path) -> Path:
    """Copy through one descriptor, hashing what is copied. Path escape, links and changed bytes all fail."""
    rel = Path(doc["rel"])
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise BuildShareError("artifact path escapes the build share")
    base = Path(doc["out"]).resolve(strict=True)
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise BuildShareError("artifact path contains a symlink")
    fd = os.open(cur, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    dest = dest_dir / cur.name
    with os.fdopen(fd, "rb") as src, open(dest, "xb") as dst:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise BuildShareError("artifact is not a regular file")
        raw = src.read(doc["size"] + 1)
        dst.write(raw)
    if len(raw) != doc["size"] or hashlib.sha256(raw).hexdigest() != doc["sha256"]:
        dest.unlink()
        raise BuildShareError("artifact bytes do not match the receipt")
    dest.chmod(0o700)
    return dest


def _share_root(factory):
    base = factory.getbasetemp()
    return (base.parent if os.environ.get("PYTEST_XDIST_WORKER") else base) / "shared-native"


@pytest.fixture(scope="session")
def built_release_receipt(tmp_path_factory: pytest.TempPathFactory) -> dict:
    """Build once for both the packaging and custody checks, before HOME is isolated per test."""
    builder = ROOT / "packaging/native/build_native.py"

    def make(out):
        result = subprocess.run([sys.executable, "-I", "-S", str(builder), "--out-dir", str(out), "--json"],
                                cwd=ROOT, text=True, capture_output=True)
        if result.returncode:
            raise RuntimeError(result.stderr[-4000:])
        receipt = json.loads(result.stdout)
        if not receipt["reproducible"] or receipt["build_a_sha256"] != receipt["build_b_sha256"]:
            raise RuntimeError("the two clean-root builds differ")
        return {"path": receipt["binary_path"], "receipt": receipt}
    ident = identity(ROOT, kind="release", profile="release", features=(), flags=(), epoch=1700000000)
    doc = shared_build(_share_root(tmp_path_factory), "release", ident, make)
    copy = private_copy(doc, tmp_path_factory.mktemp("bin"))
    assert doc["extra"]["receipt"]["sha256"] == doc["sha256"]
    return doc["extra"]["receipt"] | {"binary_path": str(copy)}


@pytest.fixture(scope="module")
def cfamily_bridge(tmp_path_factory: pytest.TempPathFactory):
    """Build the parity bridge in pytest's private directory with the pinned oracle."""
    driver = ROOT / "tests/ng/F/test_cfamily_parity.py"
    def make(out):
        done = subprocess.run(["python3.14", "-I", "-S", str(driver), "--build-bridge", str(out)], cwd=ROOT, text=True, capture_output=True)
        if done.returncode:
            raise RuntimeError(done.stderr[-4000:])
        return {"path": done.stdout.strip()}
    ident = identity(ROOT, kind="cfamily", profile="debug", features=(), flags=(), epoch=0)
    return private_copy(shared_build(_share_root(tmp_path_factory), "cfamily", ident, make), tmp_path_factory.mktemp("bin"))



@pytest.fixture(scope="session")
def shared_native_cli(tmp_path_factory):
    def make(out):
        done = subprocess.run([sys.executable, "-I", "-S", str(ROOT / "tests/ng/O/corpus_runner.py"), str(out)], cwd=ROOT, text=True, capture_output=True)
        if done.returncode:
            raise RuntimeError(done.stderr[-4000:])
        return {"path": done.stdout.strip()}
    ident = identity(ROOT, kind="debug-cli", profile="debug", features=(), flags=(), epoch=0)
    return private_copy(shared_build(_share_root(tmp_path_factory), "debug-cli", ident, make), tmp_path_factory.mktemp("bin"))



_BUILDERS = ("negative_controls[debug]", "negative_controls[with_fp]", "negative_controls[clean]", "end_to_end_with_signing_hook",
             "double_build_matches", "test_facts_oracle.py::test_n1_corpus", "test_python_version_314")


def pytest_collection_modifyitems(config, items):
    """worksteal hands each worker one contiguous slice: start every slice with one compile-bound test."""
    if os.environ.get("GF_TIER") == "0":  # no compiler: decided by fixture use, not by a path list
        compiled = {"built_release_receipt", "cfamily_bridge", "shared_native_cli"}
        slow = [i for i in items if compiled & set(getattr(i, "fixturenames", ())) or "[native-" in i.nodeid and "/ng/P/" in i.nodeid
                or any(k in i.nodeid for k in ("negative_controls[debug]", "negative_controls[with_fp]", "negative_controls[clean]", "end_to_end_with_signing_hook"))]
        config.hook.pytest_deselected(items=slow)
        drop = {id(i) for i in slow}
        items[:] = [i for i in items if id(i) not in drop]
    n = int(os.environ.get("PYTEST_XDIST_WORKER_COUNT", "0"))
    if n < 2:
        return
    heavy = [i for k in _BUILDERS for i in items if k in i.nodeid]
    rest = [i for i in items if i not in set(heavy)]
    size = len(items) / n
    for k, item in enumerate(heavy):
        rest.insert(min(len(rest), int((k % n) * size) + (k // n)), item)
    items[:] = rest
