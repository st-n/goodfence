"""Standalone Linux L1 differential and one-change benchmark. Run on CPython 3.14.x (Unicode 16.0.0)."""
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import unicodedata

ROOT = Path(__file__).resolve().parents[3]
NATIVE = ROOT / "rust/target/release/goodfence"
VOXEL = ROOT.parent / "voxel-engine"
REV = "5026a5c291f598568c3cd001b3141a63bb72aff4"
PYTHON = [sys.executable, "-m", "goodfence"]
sys.path.insert(0, str(ROOT / "tools"))
from goodfence_oracle.lease_latency import _clone_fixture, _git, _percentile, _write_lease


def run(cmd, expected=0):
    p = subprocess.run(cmd, capture_output=True, timeout=180)
    assert p.returncode == expected, (cmd, p.returncode, p.stdout[:500], p.stderr[:500])
    return p.stdout


def native(repo, lease):
    return [NATIVE, "lease-check", "--format", "json", "--root", repo, "--lease", lease]


def compare(label, repo, lease, touched=(), denied=()):
    args = ["--root", repo, "--lease", lease]
    facts = run([*PYTHON, "facts", "--jsonl", "--lease", lease, "--root", repo])
    header = json.loads(facts.partition(b"\n")[0])
    assert header["schema"] == "facts/1" and header["python_version"].startswith("3.14."), header
    rc = header["exit_code"]
    assert rc == int(bool(denied)), (label, header)
    # facts/1 has a verdict but no per-path denial list. Read those findings from the same oracle.
    oracle = json.loads(run([*PYTHON, "lease-check", "--json", *args], rc))
    out = json.loads(run(native(repo, lease), rc))
    assert out["touched"] == header["touched_set"] == sorted(touched), (label, out, header)
    assert oracle["touched_files"] == len(touched)
    assert out["denied"] == sorted({f["file"] for f in oracle["findings"]}) == sorted(denied), (label, out, oracle)
    assert out["exit_code"] == rc and out["ok"] == oracle["ok"] == (rc == 0)
    assert out["advisory"] and out["receipt_blake3"] is None
    print(label, "exit", rc, "touched", out["touched"], "denied", out["denied"], "opens", out["opens_count"])
    return out


def fixture(work, name, files, autocrlf=False):
    repo = work / name
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "core.autocrlf", str(autocrlf).lower())
    for path, data in files.items():
        (repo / path).write_bytes(data)
        os.utime(repo / path, (1000000000, 1000000000))
    commit(repo)
    return repo


def commit(repo):
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=L1", "-c", "user.email=l1@example.invalid", "commit", "-qm", "fixture")


def synthetic(work, lease):
    repo = fixture(work, "basic", {f: b"old\n" for f in ("file", "gone", "mode", "revert", "old")})
    assert compare("prime", repo, lease)["opens_count"] == 5
    assert compare("clean", repo, lease)["opens_count"] == 0
    index = repo / ".git/index"
    stamp = (repo / "file").stat().st_mtime_ns
    os.utime(index, ns=(stamp, stamp))
    assert compare("racy index", repo, lease)["opens_count"] == 5
    (repo / "file").write_bytes(b"new\n")
    os.utime(repo / "file", ns=(stamp, stamp))
    compare("restored mtime", repo, lease, ["file"])
    (repo / "gone").unlink()
    (repo / "untracked").write_bytes(b"new")
    (repo / "mode").chmod(0o755)
    (repo / "revert").write_text("staged")
    _git(repo, "add", "revert")
    (repo / "revert").write_text("old\n")
    _git(repo, "mv", "old", "new")
    changed = ["file", "gone", "mode", "new", "old", "revert", "untracked"]
    compare("union", repo, lease, changed)
    scope = _write_lease(work, "scope", "schema=1\nbase='HEAD'\nallow_globs=['file','gone','mode','old','revert']\n")
    compare("out of scope", repo, scope, changed, ["new", "untracked"])
    _git(repo, "worktree", "add", "-q", "--detach", "../linked", "HEAD")
    linked = work / "linked"
    compare("linked clean", linked, lease)
    (linked / "file").write_bytes(b"edit")
    compare("linked dirty", linked, lease, ["file"])

    attrs = b"binary.dat text=auto\nasset.bin filter=lfs -text\n"
    pointer = b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"a" * 64 + b"\nsize 3\n"
    repo = fixture(work, "attrs", {".gitattributes": attrs, "text": b"abc\n",
                                   "binary.dat": b"abc\0\n", "asset.bin": pointer}, autocrlf=True)
    compare("attributes prime", repo, lease)
    (repo / "text").write_bytes(b"abc\r\n")
    compare("autocrlf", repo, lease)
    (repo / "binary.dat").write_bytes(b"abc\0\r\n")
    compare("text=auto NUL", repo, lease, ["binary.dat"])
    (repo / "asset.bin").write_bytes(pointer.replace(b"a" * 64, b"b" * 64))
    compare("LFS pointer", repo, lease, ["binary.dat", "asset.bin"])
    (repo / ".gitattributes").write_bytes(attrs + b"text -text\n")
    compare("attributes drift", repo, lease, [".gitattributes", "asset.bin", "binary.dat", "text"])

    sub = fixture(work, "sub", {"a": b"base"})
    repo = fixture(work, "super", {"b": b"base"})
    _git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub), "module")
    commit(repo)
    (repo / "module/a").write_text("edited")
    compare("opaque submodule", repo, lease)
    commit(repo / "module")
    compare("changed gitlink", repo, lease, ["module"])


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def benchmark(work, lease):
    repo = _clone_fixture(VOXEL, work / "voxel", REV)
    assert _git(repo, "rev-parse", "HEAD").strip() == REV
    cmd = native(repo, lease)
    assert json.loads(run(cmd))["opens_count"] > 0
    clean = compare("voxel clean", repo, lease)
    assert clean["opens_count"] == 0
    trace = work / "execve.log"
    assert json.loads(run(["strace", "-f", "-e", "execve", "-o", trace, *cmd])) == clean
    assert trace.read_text().count("execve(") == 1
    print("voxel clean child execs 0")
    extra = repo / "l1-untracked.txt"
    extra.write_bytes(b"untracked\n")
    compare("voxel untracked", repo, lease, [extra.name])
    extra.unlink()
    path = repo / "NOTICE"
    path.write_bytes(path.read_bytes() + b"\nL1 benchmark\n")
    dirty = compare("voxel tracked", repo, lease, [path.name])
    assert dirty["opens_count"] == 1
    assert json.loads(run(["strace", "-f", "-e", "execve", "-o", trace, *cmd])) == dirty
    assert trace.read_text().count("execve(") == 1
    samples = []
    evidence = NATIVE.parents[1] / "l1.jsonl"
    with evidence.open("w") as log:
        print(json.dumps(dict(revision=REV, command=list(map(str, cmd)), host=platform.node(), load=os.getloadavg(),
                              native_sha256=digest(NATIVE), python_sha256=digest(Path(sys.executable)),
                              notice_sha256=digest(path), trace=trace.read_text())), file=log)
        for i in range(100):
            start = time.monotonic_ns()
            proc = subprocess.run(cmd, capture_output=True, timeout=10)
            elapsed = time.monotonic_ns() - start
            print(json.dumps(dict(id=i, elapsed_ns=elapsed, exit_code=proc.returncode,
                                  stdout=proc.stdout.decode(), stderr=proc.stderr.decode(),
                                  stdout_sha256=hashlib.sha256(proc.stdout).hexdigest(),
                                  stderr_sha256=hashlib.sha256(proc.stderr).hexdigest())), file=log)
            assert proc.returncode == 0 and not proc.stderr and json.loads(proc.stdout) == dirty, (i, proc)
            samples.append(elapsed / 1e6)
    samples.sort()
    print(f"voxel tracked n=100 failures=0 child execs=0 p50={statistics.median(samples):.3f} "
          f"p95={_percentile(samples, 95):.3f} max={max(samples):.3f} ms")
    print("evidence", evidence, digest(evidence))


def test_sticky_stop_repository_and_planted_marker(tmp_path, built_release_receipt):
    """A repository that anybody can write to is refused if goodfence is in use there. Any other one is left alone."""
    binary = built_release_receipt["binary_path"]

    def stop(path):
        return subprocess.run([binary, "hook", "stop", "--root", path], input=b"", capture_output=True, timeout=3).returncode

    for name, refused in (("used", 2), ("unused", 0)):
        work = tmp_path / name
        work.mkdir()
        repo = fixture(work, "base", {"code.py": b"x = 1\n"})
        if refused:
            (repo / ".goodfence").mkdir()
            (repo / ".goodfence/config.toml").write_bytes(b"schema = 1\n")
            commit(repo)
        linked = work / "linked"
        _git(repo, "worktree", "add", "--detach", str(linked), "HEAD")
        sub = repo / "sub"
        sub.mkdir()
        shared = work / "shared"
        (shared / ".git").mkdir(parents=True)
        for path in (repo, linked, shared):
            path.chmod(0o1777)
        assert [stop(path) for path in (repo, sub, linked, shared)] == [refused, refused, refused, 0], name
        repo.chmod(0o755)
        sub.chmod(0o1777)
        assert stop(sub) == refused, name


def test_stop_undrained_pipes_and_halt_order(tmp_path, built_release_receipt):
    from contextlib import ExitStack

    # A broken repository with a policy triggers a normal host halt, without a checker timeout.
    (tmp_path / ".git").mkdir()
    (tmp_path / ".goodfence").mkdir()
    cmd = [built_release_receipt["binary_path"], "hook", "stop", "--host", "codex"]
    normal = subprocess.run(cmd, cwd=tmp_path, input=b"", capture_output=True, timeout=2)
    assert normal.returncode == 0 and json.loads(normal.stdout)["continue"] is False and normal.stderr
    merged = subprocess.run(cmd, cwd=tmp_path, input=b"", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=2)
    assert merged.stdout == normal.stdout + normal.stderr

    def full_pipe(stack):
        reader, writer = os.pipe()
        stack.callback(os.close, reader)
        stack.callback(os.close, writer)
        os.set_blocking(writer, False)
        try:
            while True:
                os.write(writer, bytes(4096))
        except BlockingIOError:
            os.set_blocking(writer, True)
        return writer

    for block_stdout in (False, True):
        with ExitStack() as stack:
            stdout = full_pipe(stack) if block_stdout else subprocess.PIPE
            result = subprocess.run(cmd, cwd=tmp_path, input=b"", stdout=stdout, stderr=full_pipe(stack), timeout=2)
            assert result.returncode == (2 if block_stdout else 0)
            if not block_stdout:
                assert result.stdout == normal.stdout


def test_lease_witness_veto_rejects_warm_reads(tmp_path, built_release_receipt, monkeypatch):
    repo = fixture(tmp_path, "lease-test", {"code.py": b"x = 1\n"})
    lease = _write_lease(tmp_path, "lease", "schema=1\nbase='HEAD'\nallow_globs=['**']\n")
    cmd = [built_release_receipt["binary_path"], *native(repo, lease)[1:]]
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("GOODFENCE_NO_CACHE", raising=False)
    assert json.loads(run(cmd))["opens_count"] == 1
    assert json.loads(run(cmd))["opens_count"] == 0
    for key, value in [("CI", "1"), ("CI", "false"), ("GOODFENCE_NO_CACHE", "1")]:
        with monkeypatch.context() as env:
            env.setenv(key, value)
            assert json.loads(run(cmd))["opens_count"] == 1


if __name__ == "__main__":
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 14) or unicodedata.unidata_version != "16.0.0" or not __debug__:
        raise SystemExit("L1 requires CPython 3.14.x with assertions enabled")
    os.umask(0o077)
    for key in list(os.environ):
        if key == "CI" or key.startswith(("GIT_", "GOODFENCE_")):
            del os.environ[key]
    os.environ.update(PYTHONPATH=str(ROOT / "src"), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    subprocess.run(["cargo", "build", "--locked", "--release", "--manifest-path", ROOT / "rust/Cargo.toml"], check=True)
    with tempfile.TemporaryDirectory(prefix="gf-l1-") as tmp:
        work = Path(tmp)
        lease = _write_lease(work, "lease", "schema=1\nbase='HEAD'\nallow_globs=['**']\n")
        synthetic(work, lease)
        benchmark(work, lease)
    print("L1 PASS")
