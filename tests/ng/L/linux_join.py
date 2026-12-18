"""Replay the integrated release CLI with a test-only snapshot producer."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
RUST = HERE.parents[2] / "rust"
BUILD = RUST / "target/release"


def compile_sealer(out):
    output = subprocess.check_output(
        [
            "cargo", "build", "--locked", "--release",
            "--manifest-path", RUST / "Cargo.toml",
            "--message-format=json-render-diagnostics",
        ],
        text=True,
    )
    lib_path = None
    dep_dirs = set()
    for row in map(json.loads, output.splitlines()):
        if row.get("reason") != "compiler-artifact":
            continue
        for fn in row.get("filenames", ()):
            path = Path(fn)
            if path.suffix in (".rlib", ".so", ".dylib", ".dll"):
                dep_dirs.add(path.parent)
                if path.suffix == ".rlib" and row["target"]["name"] == "goodfence_native":
                    lib_path = path
    assert lib_path is not None, "cargo build did not emit goodfence_native rlib"
    src = """
#![forbid(unsafe_code)]
use goodfence_native::lease;

fn main() {
    let a: Vec<_> = std::env::args().collect();
    let input = lease::LeaseCheckArgs {
        root: a[1].clone().into(), lease_file: a[2].clone().into(), json: true,
        verify_hash: true, strict_host: false, no_cache: true, snapshot_handle: None, snapshot_manifest: None
    };
    let (image, tag) = lease::snapshot::seal(&input, [19; 32]).unwrap();
    std::fs::write(&a[3], tag).unwrap();
    std::io::Write::write_all(&mut std::io::stdout(), image.as_bytes()).unwrap();
}
"""
    shim = out / "seal.rs"
    shim.write_text(src)
    binary = out / "seal"
    cmd = ["rustc", "--edition=2024", "-C", "panic=abort", shim, "-o", binary]
    for dep_dir in sorted(dep_dirs):
        cmd.extend(["-L", f"dependency={dep_dir}"])
    cmd.extend(["--extern", f"goodfence_native={lib_path}"])
    subprocess.run(cmd, check=True)
    return binary


def replay(work, sealer):
    exe = BUILD / "goodfence"
    co = work / "checkout"
    co.mkdir()
    lease = work / "lease"
    lease.write_text("schema=1\nbase='HEAD'\nallow_globs=['a.rs']\n")
    (work / ".gf-snapshot-key").write_bytes(secrets.token_bytes(32))
    (work / ".gf-snapshot-key").chmod(0o600)

    def git(*args):
        subprocess.run(["git", "-C", co, *args], check=True)

    def check(*opts, expected=0, data=None, trace=False):
        log = work / "trace"
        prefix = ["strace", "-f", "-e", "trace=%file,%network,%process", "-o", log] if trace else []
        cmd = [*prefix, exe, "lease-check", "--root", co, "--lease", lease, "--format", "json", *opts]
        proc = subprocess.run(cmd, input=data, capture_output=True, timeout=10)
        assert proc.returncode == expected, (proc.stdout, proc.stderr)
        if trace:
            raw = log.read_text()
            assert raw.count("execve(") == 1 and "socket(" not in raw and "connect(" not in raw
            assert "gf-never-open" not in raw
            if not expected:
                assert not any("openat(" in s and '"a.rs"' in s for s in raw.splitlines())
        if expected != 2:
            return json.loads(proc.stdout)

    git("init", "-q")
    a = co / "a.rs"
    a.write_bytes(b"good")
    os.utime(a, (1000000000, 1000000000))
    git("add", ".")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "first")
    assert check()["opens_count"] == 1
    assert check("--strict-host", trace=True)["opens_count"] == 0
    with ThreadPoolExecutor(16) as pool:
        for result in pool.map(lambda _: check("--verify-hash"), range(16)):
            assert result["opens_count"] == 1 and result["advisory"]
    assert check()["opens_count"] == 0
    print("clean opens 0, children 0, 16 concurrent private replacements passed")
    tag = work / "tag"
    image = subprocess.check_output([sealer, co, lease, tag])
    flags = ["--snapshot-handle", "stdin", "--snapshot-manifest", tag]
    a.write_bytes(b"edit")
    os.utime(a, (1000000000, 1000000000))
    assert check()["touched"] == ["a.rs"]
    sealed = check(*flags, data=image)
    assert sealed["touched"] == [] and not sealed["advisory"] and len(sealed["receipt_blake3"]) == 64
    check(*flags, expected=2, data=image[:-1])
    with (work / "mutable").open("w+b") as f:
        f.write(image)
        f.seek(0)
        cmd = [exe, "lease-check", "--root", co, "--lease", lease, *flags]
        assert subprocess.run(cmd, stdin=f, capture_output=True).returncode == 2
    (work / ".gf-snapshot-key").write_bytes(secrets.token_bytes(32))
    check(*flags, expected=2, data=image)
    print("restored mtime, sealed pipe, truncation and key mismatch passed")
    git("worktree", "add", "-q", "--detach", "../linked", "HEAD")
    original = co
    co = work / "linked"
    assert check()["ok"]
    for path, prefix in [(co / ".git", "gitdir: "), (original / ".git/worktrees/linked/commondir", "")]:
        good = path.read_bytes()
        for value in (r"\\gf-never-open\share", r"\\.\pipe\gf-never-open"):
            path.write_text(prefix + value + "\n")
            check(expected=2, trace=True)
            path.write_bytes(good)
            assert check()["ok"]
    print("linked worktree and four UNC/pipe refusals, zero target opens or connections")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        binary = compile_sealer(tmp)
        # Reproduce the D5 sticky ceiling below a private 0700 parent.
        ceiling = tmp / "ceiling"
        ceiling.mkdir()
        ceiling.chmod(0o1702)
        work = ceiling / "test"
        work.mkdir()
        replay(work, binary)
