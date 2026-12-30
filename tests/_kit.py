"""Shared temporary git repository helpers for goodfence tests."""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

from goodfence import git_io, policy
from goodfence.cli import main as cli_main


def git_run(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Runs a git command in `root` and asserts success."""
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def git_init_and_commit(root: Path, files: dict[str, str], message: str = "init") -> str:
    """Initializes a git repo at `root`, writes `files`, commits, and returns HEAD sha."""
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    git_run(root, "init", "-b", "main")
    git_run(root, "config", "user.email", "dev@example.com")
    git_run(root, "config", "user.name", "Test Dev")
    git_run(root, "add", "-A")
    git_run(root, "commit", "-m", message)
    return git_run(root, "rev-parse", "HEAD").stdout.strip()


def git_commit_all(root: Path, message: str) -> str:
    """Stages all changes in `root`, commits, and returns HEAD sha."""
    git_run(root, "add", "-A")
    git_run(root, "commit", "-m", message)
    return git_run(root, "rev-parse", "HEAD").stdout.strip()


def git_stage_blob(root: Path, rel: str | bytes, content: str | bytes = b"", mode: str = "100644") -> str:
    """Writes a Git blob and stages it directly into `.git/index` without touching the worktree."""
    raw = content.encode("utf-8") if isinstance(content, str) else content
    rel_b = rel.encode("utf-8") if isinstance(rel, str) else rel
    blob = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(root), "hash-object", "-w", "--stdin"],
        input=raw, check=True, capture_output=True,
    ).stdout.decode("ascii").strip()
    subprocess.run(
        [b"git", b"--no-optional-locks", b"-C", os.fsencode(root),
         b"-c", b"core.precomposeunicode=false", b"-c", b"core.ignorecase=false",
         b"update-index", b"--add",
         b"--cacheinfo", f"{mode},{blob},".encode("ascii") + rel_b],
        check=True, capture_output=True,
    )
    return blob


def git_commit_tree_files(
    root: Path, files: dict[str, str | bytes], message: str = "init", *, init: bool = True,
) -> str:
    """Creates a Git commit + index directly via `mktree`/`read-tree`, supporting APFS-colliding paths."""
    if init:
        root.mkdir(parents=True, exist_ok=True)
        git_run(root, "init", "-q", "-b", "main")
        git_run(root, "config", "user.email", "dev@example.com")
        git_run(root, "config", "user.name", "Test Dev")
    tree: dict = {}
    for rel, content in files.items():
        cur = tree
        parts = rel.split("/")
        for part in parts[:-1]:
            cur = cur.setdefault(part, {})
        cur[parts[-1]] = content.encode("utf-8") if isinstance(content, str) else content

    def _build(node: dict) -> str:
        entries = []
        for name in sorted(node):
            val = node[name]
            if isinstance(val, dict):
                entries.append(f"040000 tree {_build(val)}\t{name}\0".encode("utf-8"))
            else:
                oid = subprocess.run(
                    ["git", "--no-optional-locks", "-C", str(root), "hash-object", "-w", "--stdin"],
                    input=val, check=True, capture_output=True,
                ).stdout.decode("ascii").strip()
                entries.append(f"100644 blob {oid}\t{name}\0".encode("utf-8"))
        return subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "mktree", "-z"],
            input=b"".join(entries), check=True, capture_output=True,
        ).stdout.decode("ascii").strip()

    root_tree = _build(tree)
    parents = []
    if not init:
        parents = ["-p", git_run(root, "rev-parse", "HEAD").stdout.strip()]
    commit = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(root), "commit-tree", root_tree, *parents, "-m", message],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    git_run(root, "update-ref", "HEAD", commit)
    git_run(root, "read-tree", "HEAD")
    return commit


def run_check_json(root: Path, *extra_args: str, capsys) -> tuple[int, dict]:
    """Runs `goodfence check --json` and parses JSON output."""
    rc = cli_main(["check", "--root", str(root), "--json", *extra_args])
    out = capsys.readouterr().out
    return rc, json.loads(out)


def assert_flat_cost(name: str, cost, small, large, *, limit: float, rounds: int = 5) -> None:
    """`cost(data)`, a time per unit of input, must grow by less than `limit` from `small` to `large`.

    The sizes alternate, so a slow stretch of a shared runner hits both. A miss is measured again, three times
    in all: a scanner that is not linear misses every time, because its growth does not depend on the machine.
    """
    seen = []
    for _ in range(3):
        pairs = [(cost(small), cost(large)) for _ in range(rounds)]
        low, high = (min(column) for column in zip(*pairs, strict=True))
        if high < low * limit:
            return
        seen.append(f"{low:.3g} -> {high:.3g}")
    raise AssertionError(f"{name}: cost per unit grew {limit}x or more in every measurement: {', '.join(seen)}")


@contextmanager
def chunked_resaver(target: Path, payload: bytes, *, chunk_size: int = 4096, pause_s: float = 0.0002):
    """Repeatedly overwrites `target` in chunks and yields a lock-guarded `(epoch, complete)` reader."""
    chunks = [payload[i:i + chunk_size] for i in range(0, len(payload), chunk_size)]
    stop, lock, state = threading.Event(), threading.Lock(), [0, True]

    def _run() -> None:
        while not stop.is_set():
            with lock:
                state[0], state[1] = state[0] + 1, False
            with open(target, "wb") as fh:
                for chunk in chunks:
                    fh.write(chunk)
                    fh.flush()
                    with lock:
                        state[0] += 1
                    time.sleep(pause_s)
            with lock:
                state[0], state[1] = state[0] + 1, True

    def _snapshot() -> tuple[int, bool]:
        with lock:
            return (state[0], state[1])

    worker = threading.Thread(target=_run, daemon=True)
    worker.start()
    try:
        yield _snapshot
    finally:
        stop.set()
        worker.join(timeout=5)


def observe_resave_scan(monkeypatch, target_rel: str, snapshot):
    """Observe writer epochs around `target_rel`'s read and final verification without altering check logic."""
    events: dict[str, tuple[int, bool] | None] = {"read_before": None, "read_after": None, "verify": None}
    orig_read, orig_verify = git_io._read_source, policy.verify_worktree_reads

    def _wrapped_read(repo, rel, *args, **kwargs):
        if rel == target_rel and events["read_before"] is None:
            events["read_before"] = snapshot()
            try:
                return orig_read(repo, rel, *args, **kwargs)
            finally:
                events["read_after"] = snapshot()
        return orig_read(repo, rel, *args, **kwargs)

    def _wrapped_verify(*args, **kwargs):
        events["verify"] = snapshot()
        return orig_verify(*args, **kwargs)

    monkeypatch.setattr(git_io, "_read_source", _wrapped_read)
    monkeypatch.setattr(policy, "verify_worktree_reads", _wrapped_verify)
    return events


def stop_team_repo(root: Path) -> Path:
    """A committed team-mode repository with one Python file, for Stop hook tests."""
    from goodfence.baseline import write_init_files
    from goodfence.config import CONFIG_REL, format_config

    git_init_and_commit(root, {CONFIG_REL: format_config(mode="team", target="main"), "code.py": "a=1"})
    write_init_files(root, [], {}, {})
    git_commit_all(root, "team authority")
    return root


def stop_mixed_repo(repo: Path, case: str, target: str | None) -> tuple[str, str, str]:
    """Make three distinguishable policy revisions, returning HEAD, the first tip and the second tip."""
    from goodfence.agent.attach import MARKER_REL
    from goodfence.baseline import write_init_files
    from goodfence.config import CONFIG_REL

    cfg = 'schema = 1\nmode = "team"\n'
    first = git_init_and_commit(repo, {CONFIG_REL: cfg})
    if case != "master-only":  # A remote team config alone establishes attachment.
        write_init_files(repo, [], {}, {})
        first = git_commit_all(repo, "first policy")
    git_run(repo, "switch", "-c", "topic")
    (repo / CONFIG_REL).write_text(cfg + "# second\n")
    second = git_commit_all(repo, "second policy")
    mode = "local" if case in ("local", "local-marker", "master-only", "direct") else "team"
    config = f'schema = 1\nmode = "{mode}"\n'
    (repo / CONFIG_REL).write_text(config + (f'target = "{target}"\n' if target else "# changed\n"))
    head = git_commit_all(repo, "new policy")

    origin = "refs/remotes/origin/"
    if case == "master-only":
        git_run(repo, "update-ref", origin + "master", first)
        return head, first, second
    git_run(repo, "update-ref", origin + "main", head if case == "stale" else second)
    if case in ("direct", "direct==HEAD"):
        git_run(repo, "update-ref", origin + "HEAD", "HEAD" if case == "direct==HEAD" else first)
    elif case == "stale":
        git_run(repo, "update-ref", origin + "release/old", first)
        git_run(repo, "symbolic-ref", origin + "HEAD", origin + "release/old")
    else:
        git_run(repo, "symbolic-ref", origin + "HEAD", origin + "main")
    if case == "remote-only":
        git_run(repo, "branch", "-d", "main")
    if case in ("explicit-first", "same-tip"):
        git_run(repo, "update-ref", origin + "release", first if case == "explicit-first" else second)
    if case in ("marker", "local-marker"):
        (repo / ".git" / MARKER_REL).write_text(json.dumps({"mode": "team", "target": "origin/main"}))
    return head, first, second


def stop_verdict(rule: str | None = None) -> subprocess.CompletedProcess[str]:
    """A `goodfence check --json` child result: clean, or one HARD FAIL `goodfence-<rule>` at code.py:1."""
    rows = [{"severity": "HARD FAIL", "rule": "goodfence-" + rule, "line": 1, "file": "code.py",
             "symbol": "x", "expected": "clean", "actual": "violation", "detail": ""}] if rule else []
    result = {"ok": not rows, "mode": "team", "hard_fail": len(rows), "findings": rows}
    return subprocess.CompletedProcess([], len(rows), json.dumps(result), "")


def stop_answer_holds(rc: int, out: str, err: str) -> bool:
    """Whether Claude Code and Codex both keep the agent, or halt it with a message, on this Stop answer.

    Claude Code takes exit 2 with a blank stdout and one of two phrases on stderr for a missing script and lets the
    agent stop (https://code.claude.com/docs/en/hooks, "Exit code output"). Codex does so when stderr is blank.
    """
    if rc == 0:
        record = json.loads(out) if out.strip() else {}
        return record.get("continue") is False or (record.get("decision") == "block" and bool(record["reason"].strip()))
    missing_script = not out.strip() and any(words in err.lower() for words in ("no such file", "can't open"))
    return rc == 2 and bool(err.strip()) and not missing_script


def find_native_binary() -> Path | None:
    """Locate the native Rust `goodfence` binary if explicitly set or built locally."""
    env_bin = os.environ.get("GOODFENCE_NATIVE_BIN")
    if env_bin:
        candidate = Path(env_bin)
        if not candidate.is_file():
            raise AssertionError(f"GOODFENCE_NATIVE_BIN={env_bin!r} does not exist")
        return candidate
    repo_root = Path(__file__).resolve().parents[1]
    for rel in ("rust/target/debug/goodfence", "rust/target/release/goodfence"):
        candidate = repo_root / rel
        if candidate.is_file():
            return candidate
    return None


def run_antigravity(capsys, **kwargs) -> tuple[int, dict, str]:
    """Run the Antigravity Stop transport: (rc, the one parsed stdout record, stderr)."""
    from goodfence.agent import hook

    capsys.readouterr()
    rc = hook.stop_transport("antigravity", **kwargs)
    captured = capsys.readouterr()
    assert captured.out.endswith("\n") and captured.out.count("\n") == 1
    return rc, json.loads(captured.out), captured.err


def stop_answer(engine: list[str], state: Path, payload: dict | bytes, *extra: str) -> tuple[int, bytes]:
    """Run the Antigravity Stop hook of one engine with its own state folder: (rc, stdout)."""
    state.mkdir(mode=0o700, exist_ok=True)
    env = {**os.environ, "GOODFENCE_STATE_DIR": str(state), "GOODFENCE_NO_LOCAL_METRICS": "1"}
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    done = subprocess.run([*engine, "hook", "stop", "--host", "antigravity", *extra], cwd="/tmp",
                          input=raw, capture_output=True, env=env, timeout=60)
    return done.returncode, done.stdout


def without_advice(answer: tuple[int, bytes]) -> tuple[int, bytes]:
    """A native Stop answer as Python gives it: only native says below the first finding of a rule what to do next."""
    out, told = re.subn(rb'\\n {6}[^"\\]*', b"", answer[1])
    assert told == int(b"HARD FAIL(s)" in out), out
    return answer[0], out


BASELINE = 'schema = 1\ndetector = "goodfence/2"\n[suppressions]\n'


def policy_repo(repo, config, policy=None, change=None):
    """A policy on `main`, and one commit on `topic` that changes `change`."""
    git_init_and_commit(repo, {".goodfence/config.toml": config, ".goodfence/baseline.toml": BASELINE,
                               "a.py": "def f(a):\n    return a\n", **(policy or {})})
    git_run(repo, "switch", "-c", "topic")
    for path, text in (change or {"a.py": "def f(a):\n    return a + 1\n"}).items():
        (repo / path).write_text(text)
    git_commit_all(repo, "change")


def both(native, repo, *args):
    """Run one command in both engines; return exit code, stdout and stderr of Python, then of native."""
    runs = [subprocess.run([*cli, *args], cwd=repo, text=True, capture_output=True, timeout=30)
            for cli in ([sys.executable, "-P", "-m", "goodfence"], [str(native)])]
    return [(p.returncode, p.stdout, p.stderr) for p in runs]


def verdicts(native, repo):
    """Exit code and blocking rules of `check --ci --target main` in both engines, which must agree."""
    runs = both(native, repo, "check", "--ci", "--target", "main", "--json", "--root", ".")
    seen = [(rc, sorted({f["rule"] for f in json.loads(out)["findings"] if f["severity"] == "HARD FAIL"}))
            for rc, out, _ in runs]
    assert seen[0] == seen[1], runs
    return seen[0]


def without_notices(stream, args):
    """`facts/1` of native without the one header field that Python does not have: it says that nothing was compared."""
    first, _, rows = stream.partition("\n")
    header = json.loads(first)
    if "notices" not in header:
        return stream
    [notice] = header.pop("notices")
    assert "--check" in args and notice.startswith("[NOT COMPARED] ") and notice.endswith(": the target is HEAD itself"), (args, notice)
    return json.dumps(header, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n" + rows


def edge_differences(native, root, config, cases, stored=""):
    """Files on which the engines disagree. `cases` maps a path to its text before and after the change, and `stored`
    has the ignores of the first text that the baseline knows. Native counts those that it does not know as old ones."""
    repo = root / f"r{len(list(root.iterdir()))}"

    def write(which):
        for path, texts in cases.items():
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            (repo / path).write_bytes(texts[which].encode())

    git_init_and_commit(repo, {".goodfence/config.toml": config, ".goodfence/baseline.toml": BASELINE + stored})
    git_run(repo, "config", "core.autocrlf", "false")
    write(0)
    git_commit_all(repo, "before")
    git_run(repo, "switch", "-c", "topic")
    write(1)
    git_commit_all(repo, "after")
    runs = both(native, repo, "check", "--ci", "--target", "main", "--json", "--root", ".")
    if 2 in (runs[0][0], runs[1][0]):  # one file stops the whole check: find it
        if len(cases) == 1:
            return [] if runs[0][0] == runs[1][0] else [(*cases.items(), *runs)]
        items = list(cases.items())
        half = len(items) // 2
        return [row for part in (items[:half], items[half:]) for row in edge_differences(native, root, config, dict(part), stored)]
    # Both block a lone CR. They only number the lines after it differently in Rust.
    lone_cr = any(path.endswith(".rs") and re.search(r"\r(?!\n)", texts[1]) for path, texts in cases.items())
    seen = [{}, {}]
    for found, (_, out, _) in zip(seen, runs):
        for f in json.loads(out)["findings"]:
            line = None if lone_cr and f["symbol"] == "suppressions.rust:root" else f["line"]
            found.setdefault(f["file"], []).append((f["severity"], f["rule"], line, f["symbol"], f["actual"]))
    # Python closes every kind of bracket from one stack. Where the edit left a bracket or quote open, it calls a
    # full C-family test empty. Native keeps the kinds apart.
    for path, texts in cases.items():
        count = [[text.count(c) for c in "()[]{}\"'`"] for text in texts]
        if path.endswith((".cs", ".cpp", ".kt", ".swift", ".ts")) and count[0] != count[1]:
            only = [f for f in seen[0].get(path, []) if f[1] == "goodfence-test-gutted" and f[4] == "empty" and f not in seen[1].get(path, [])]
            seen[0][path] = [f for f in seen[0].get(path, []) if f not in only]
    return [(path, cases.get(path), *(found.get(path) for found in seen)) for path in sorted({*seen[0], *seen[1]})
            if sorted(seen[0].get(path, [])) != sorted(seen[1].get(path, []))]
