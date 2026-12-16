"""Validate T7 failure accounting and run an unqualified Linux process-launch smoke cell."""
from hashlib import sha256
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import collector as c


def rejects(f):
    try:
        f()
    except ValueError:
        return
    raise AssertionError("accepted invalid evidence")


def smoke(root):
    tool = HERE.parents[2] / "rust/target/debug/goodfence"
    empty = sha256(b"").hexdigest()
    expected = sha256(b"goodfence 0.12.0-ng.1\n").hexdigest()
    arm = dict(argv=[str(tool), "--version"], sha256=c.digest(tool),
               expected={"exit": 0, "stdout": expected, "stderr": empty})
    plan = dict(id="launch-only", scope="version", seed=20261214, cell="fast", cache="os",
                threads=1, timeout_s=5, arms=dict(native=arm), dirty_patch_sha256=empty,
                root=str(root), host=platform.node())
    print(c.collect(plan, root / "launch"))
    rows = [dict(id=k, elapsed_ns=i, valid=True) for i, (k, _) in enumerate(c.schedule(plan), 1)]
    assert c.summarize(plan, rows)["native"]["p95_ns"] == 95
    rejects(lambda: c.summarize(plan, rows[1:]))
    rejects(lambda: c.summarize(plan, rows + rows[:1]))
    rows[0]["valid"] = False
    assert not c.summarize(plan, rows)["native"]["passed"]
    rejects(lambda: c.tach(b"[]", 1, root))


def controls(root, tach, native=None):
    (root / "tach.toml").write_text('source_roots = ["."]\n[[modules]]\npath = "left"\n'
        'depends_on = []\n[[modules]]\npath = "right"\ndepends_on = ["shared"]\n[[modules]]\npath = "shared"\ndepends_on = []\n')
    (root / "shared.py").write_text("")
    (root / "right.py").write_text("import shared\n")
    trials = []
    for planted in (False, True):
        (root / "left.py").write_text("import right\n" if planted else "")
        p = subprocess.run([tach, "check", "--dependencies", "--output", "json"],
                           cwd=root, capture_output=True, timeout=30)
        edges = c.tach(p.stdout, p.returncode, root)
        expected = {("left.py", "right.py")} if planted else set()
        assert edges == expected and not p.stderr
        if native:
            assert native(planted) == edges
        trials.append((edges, expected))
    print(c.coverage(trials))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        smoke(Path(folder))
        if len(sys.argv) == 2:
            controls(Path(folder), Path(sys.argv[1]).resolve())
