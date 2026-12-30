"""Regenerate the small packed Git twin for the cacheless disk/pack boundary."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as name:
    root = Path(name)
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_DATE="2026-12-14T00:00:00+0000", GIT_COMMITTER_DATE="2026-12-14T00:00:00+0000")

    def git(*args):
        return subprocess.check_output(["git", "-c", "user.email=fixture@example.invalid",
            "-c", "user.name=Fixture", "-c", "core.autocrlf=false", *args], cwd=root, env=env)

    git("init", "-q", "-b", "main")
    src = root / "probe.py"
    for n in range(3):
        src.write_bytes(b"# a line of text\n" * 100 + f"x={n}\n".encode())
        git("add", "probe.py")
        git("commit", "-qm", "generation")
    git("repack", "-ad")
    git("prune-packed")
    admin = root / ".git"
    files = {"config": b"[core]\nrepositoryformatversion = 0\nautocrlf = true\nfilemode = true\n"}
    for path in ("HEAD", "refs/heads/main", "index"):
        files[path] = (admin / path).read_bytes()
    for p in (admin / "objects/pack").iterdir():
        if p.suffix in (".pack", ".idx"):
            files[p.relative_to(admin).as_posix()] = p.read_bytes()
    listing = git("verify-pack", "-v", str(next((admin / "objects/pack").glob("*.idx"))))
    assert b"chain length" in listing
    print(json.dumps({k: v.hex() for k, v in files.items()}, sort_keys=True))
