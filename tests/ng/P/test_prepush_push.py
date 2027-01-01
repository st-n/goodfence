"""Real Git pushes and direct protocol probes, shared by both engines and object formats."""

import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

import pytest

CASES = json.loads(Path(__file__).with_name("prepush_cases.json").read_text())
PYTHON = [sys.executable, "-E", "-P", "-m", "goodfence"]
GOOD = "def a():\n    return 2\n"
BAD = GOOD.rstrip() + "  # noqa: E501\n"
CONFIG = 'schema = 1\nmode = "team"\ntarget = "%s"\nlanguages = ["python"]\nprotected_globs = ["ci.yml"]\n'
ALLOW = '[hooks]\nallow_orphan_refs = ["refs/heads/gh-pages"]\n'
URL = "https://bob:hunter2secret@h.invalid/x"


def snapshot(*roots):
    result = {}
    for root in roots:
        for path in root.rglob("*"):
            stat = path.lstat()
            digest = hashlib.sha256(path.read_bytes()).digest() if path.is_file() else None
            result[path] = stat.st_mode, stat.st_mtime_ns, digest
    return result


# Snapshot *inside* Git's invocation. A successful push updates tracking refs
# and reflogs itself after the hook exits. Include the common store in linked layouts.
WRAPPER = """#!/bin/sh
exec {python} -I -B {script} {command} "$@"
"""


def observed_hook():
    roots = [Path.cwd(), Path(subprocess.check_output(
        ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], text=True).strip())]
    before = snapshot(*roots)
    result = subprocess.run(sys.argv[1:], check=False)
    after = snapshot(*roots)
    assert after == before, sorted(str(p) for p in before.keys() | after.keys() if before.get(p) != after.get(p))
    print(f"observed={result.returncode}", file=sys.stderr)
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(observed_hook())


def write(root, path, text):
    dest = root / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text)


def git(repo, *args):  # Git's housekeeping can outlive a commit and change what `snapshot` compares.
    return subprocess.check_output(["git", "-c", "maintenance.auto=false", *args], cwd=repo, text=True, stderr=subprocess.PIPE).strip()


def commit(repo, text=None):
    if text is not None:
        write(repo, "pkg/a.py", text)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "change")
    return git(repo, "rev-parse", "HEAD")


def publish(repo, *refs):
    git(repo, "push", "-q", "--no-verify", "origin", *(refs or ("main",)))


class Suite:
    def __init__(self, root, fmt, engine):
        self.root = root
        self.option = "--object-format=" + fmt
        self.zero = "0" * (40 if fmt == "sha1" else 64)
        self.native = engine != PYTHON
        self.cmd = [*engine, "hook", "pre-push"]
        self.seen = []
        self.number = 0

    def setup(self, target="origin/main", *, push=True, local=False, extra=""):
        self.number += 1
        repo = self.root / f"r{self.number}"
        self.remote = str(self.root / f"b{self.number}.git")
        git(self.root, "init", "-q", "--bare", self.option, self.remote)
        git(self.root, "init", "-q", self.option, str(repo))
        git(repo, "remote", "add", "origin", self.remote)
        if not local:
            write(repo, ".goodfence/config.toml", CONFIG % target + extra)
            write(repo, ".goodfence/baseline.toml", 'schema = 1\ndetector = "goodfence/2"\n')
        write(repo, "ci.yml", "x\n")
        commit(repo, "def a():\n    return 1\n")
        if push:
            publish(repo)
        if local:
            subprocess.run([*PYTHON, "attach", ".", "--target", target], cwd=repo, check=True)
        self.hook = repo / ".git/hooks/pre-push"
        self.hook.write_text(WRAPPER.format(python=shlex.quote(sys.executable), script=shlex.quote(__file__),
                                             command=shlex.join(self.cmd)))
        self.hook.chmod(0o755)
        return repo

    def check(self, number, code, text):
        case = CASES[number - 1]
        self.seen.append(number)
        want = case.get("native", case["rc"]) if self.native else case["rc"]
        assert "hunter2secret" not in text and "https://bob" not in text
        assert code == want, (case, text)
        if not (self.native and "native" in case):
            assert case.get("note", "") in text, (case, text)

    def push(self, number, repo, *refs, remote="origin"):
        p = subprocess.run(["git", "push", remote, *refs], cwd=repo, capture_output=True, text=True)
        text = p.stdout + p.stderr
        matches = [code for code in (0, 1, 2) if f"observed={code}" in text]
        assert len(matches) == 1 and (p.returncode == 0) == (matches[0] == 0), (number, text)
        self.check(number, matches[0], text)

    def raw(self, number, repo, data, *args):
        before = snapshot(repo)
        p = subprocess.run([*self.cmd, *args], cwd=repo, input=data, capture_output=True, text=True)
        assert snapshot(repo) == before, number
        self.check(number, p.returncode, p.stdout + p.stderr)

    def line(self, oid, ref="refs/heads/topic"):
        return f"HEAD {oid} {ref} {self.zero}\n"

    def topics(self):
        repo = self.setup()
        git(repo, "checkout", "-qb", "topic")
        commit(repo, GOOD)
        self.push(1, repo, "topic")
        bad = commit(repo, BAD)
        self.push(2, repo, "topic")
        write(repo, "pkg/a.py", GOOD)
        self.push(3, repo, "topic")
        git(repo, "checkout", "-qf", "main")
        self.push(4, repo, "topic")
        self.push(5, repo, bad + ":refs/heads/zz")
        shutil.rmtree(repo / ".goodfence")
        self.push(6, repo, "topic")
        git(repo, "checkout", "-q", "--", ".")
        git(repo, "tag", "-am", "x", "v1", "topic")
        self.push(7, repo, "v1")
        git(repo, "tag", "blob", git(repo, "rev-parse", "main:ci.yml"))
        self.push(8, repo, "blob")
        self.push(9, repo, "main")
        git(repo, "checkout", "-q", "topic")
        self.push(10, repo, "main")
        git(repo, "checkout", "-q", "main")
        self.push(11, repo, ":topic")
        publish(repo, "main:refs/heads/to-delete")
        self.push(12, repo, ":to-delete", "topic")
        deletion = f"(delete) {self.zero} refs/heads/nope {self.zero}\n"
        args = ("origin", self.remote)
        line = self.line(bad)
        for i, data in enumerate([deletion + line, deletion, line[:-1] + "\r\n", line[:-1], "junk\n"], 13):
            self.raw(i, repo, data, *args)
        self.raw(18, repo, "", "origin")
        self.raw(19, repo, "")
        self.raw(20, repo, "", "--head")
        git(repo, "checkout", "-q", "topic")
        self.raw(21, repo, "", "--head")
        self.raw(22, repo, "")
        self.raw(23, repo, line)
        git(repo, "checkout", "-q", "main")
        main = git(repo, "rev-parse", "main")
        self.raw(24, repo, "".join(self.line(main, f"refs/tags/t{i}") for i in range(5000)), *args)
        commit(repo, BAD)
        self.push(25, repo, "main")

    def targets(self):
        repo = self.setup("main")
        commit(repo, BAD)
        self.push(26, repo, "main")
        git(repo, "checkout", "-qb", "side")
        self.push(27, repo, "side")
        repo = self.setup()
        commit(repo, GOOD)
        publish(repo)
        write(repo, ".goodfence/config.toml", (CONFIG % "origin/main").split("protected_globs")[0])
        write(repo, "pkg/a.py", "def a():\n    return 3\n")
        git(repo, "commit", "-qam", "loosen", "--amend")
        self.push(28, repo, "+main")
        repo = self.setup()
        other = self.root / "other"
        git(self.root, "clone", "-q", self.remote, str(other))
        commit(other, GOOD)
        publish(other)
        git(repo, "commit", "-qm", "z", "--allow-empty")
        self.push(29, repo, "+main")
        repo = self.setup()
        git(repo, "checkout", "-qb", "topic")
        bad = commit(repo, BAD)
        self.raw(30, repo, self.line(bad, "refs/notes/x"))
        self.push(31, repo, "topic:refs/for/main")
        self.raw(32, repo, self.line(git(repo, "rev-parse", "main:ci.yml")))
        git(repo, "checkout", "-qb", "rel", "main")
        write(repo, ".goodfence/config.toml", CONFIG % "origin/rel")
        commit(repo)
        publish(repo, "rel")
        git(repo, "checkout", "-q", "topic")
        self.push(33, repo, "topic")
        write(repo, ".goodfence/config.toml", CONFIG % "origin/nope")
        commit(repo)
        self.push(34, repo, "topic")
        self.push(35, self.setup(push=False), "main")
        repo = self.setup(push=False)
        write(repo, "pkg/test_a.py", "import pytest\n@pytest.mark.skip\ndef test_a():\n    pass\n")
        commit(repo)
        self.push(36, repo, "main")
        repo = self.setup(push=False)
        git(repo, "checkout", "-qb", "topic")
        commit(repo, GOOD)
        self.push(37, repo, "topic")
        self.push(38, repo, "main", "topic")
        repo = self.setup()
        upstream = str(self.root / "upstream.git")
        git(self.root, "init", "-q", "--bare", self.option, upstream)
        git(repo, "remote", "add", "upstream", upstream)
        git(repo, "push", "-q", "--no-verify", "upstream", "main")
        self.push(39, repo, "main", remote="upstream")
        commit(repo, BAD)
        self.push(40, repo, "main", remote="upstream")
        self.push(41, repo, "main", remote=self.remote)

    def history(self):
        repo = self.setup()
        git(repo, "checkout", "-qb", "topic")
        write(repo, "pkg/n.py", "def n():\n    return 1\n")
        commit(repo)
        git(repo, "checkout", "-q", "main")
        commit(repo, "def a():\n    return 9\n")
        publish(repo)
        # An already stored merge must not even have its mtime freshened.
        git(repo, "merge-tree", "--write-tree", "main", "topic")
        self.push(42, repo, "topic")
        git(repo, "checkout", "-q", "topic")
        commit(repo, GOOD)
        self.push(43, repo, "topic")
        commit(repo, BAD)
        self.push(44, repo, "topic")
        repo = self.setup(push=False)
        write(repo, "pkg/old.py", "import os  # noqa: F401\n")
        commit(repo)
        publish(repo)
        (repo / ".goodfence/baseline.toml").unlink()
        subprocess.run([*PYTHON, "init", "--root", "."], cwd=repo, check=True)
        commit(repo)
        publish(repo)
        git(repo, "checkout", "-qb", "topic")
        write(repo, "pkg/n.py", "def n():\n    return 1\n")
        commit(repo)
        git(repo, "checkout", "-q", "main")
        write(repo, "pkg/old.py", "import os\nprint(os)\n")
        subprocess.run([*PYTHON, "accept", "--root", "."], cwd=repo, check=True)
        commit(repo)
        assert git(repo, "diff", "--name-only", "HEAD~1", "--", ".goodfence")
        publish(repo)
        self.push(45, repo, "topic")

    def authority(self):
        def orphan(extra="", bad=False):
            repo = self.setup(extra=extra)
            git(repo, "checkout", "-q", "--orphan", "gh-pages")
            git(repo, "rm", "-rqf", ".")
            write(repo, "index.html", "x")
            write(repo, "gen.py", BAD if bad else GOOD)
            commit(repo)
            return repo

        self.push(46, orphan(), "gh-pages")
        repo = self.setup()
        git(repo, "checkout", "-qb", "topic")
        git(repo, "rm", "-rq", ".goodfence")
        commit(repo, BAD)
        self.push(47, repo, "topic")
        repo = self.setup()
        git(repo, "checkout", "-qb", "weak")
        commit(repo, BAD)
        publish(repo, "weak")
        git(repo, "checkout", "-qb", "topic")
        write(repo, ".goodfence/config.toml", CONFIG % "origin/weak")
        commit(repo)
        self.push(48, repo, "topic")
        repo = orphan(ALLOW)
        self.push(49, repo, "gh-pages")
        self.push(50, repo, "gh-pages:refs/heads/gh-pages2")
        self.push(51, orphan(ALLOW, True), "gh-pages")

    def layouts(self):
        repo = self.setup(local=True)
        git(repo, "checkout", "-qb", "topic")
        commit(repo, GOOD)
        self.push(52, repo, "topic")
        commit(repo, BAD)
        write(repo, "pkg/a.py", GOOD)
        self.push(53, repo, "topic")
        git(repo, "checkout", "-q", "--", ".")
        linked = self.root / "linked"
        git(repo, "worktree", "add", "-q", "-b", "t2", str(linked))
        self.push(54, linked, "t2")
        with (repo / ".goodfence/baseline.toml").open("a") as f:
            f.write("\n# drift\n")
        self.push(55, repo, "topic")
        shutil.rmtree(repo / ".goodfence")
        self.push(56, repo, "topic")
        for i in (57, 58):
            repo = self.setup()
            if i == 58:
                write(repo, ".git/goodfence-attached.json", '{"mode":"team","target":"origin/main"}')
            linked = self.root / f"linked{i}"
            git(repo, "worktree", "add", "-q", "-b", "topic", str(linked))
            commit(linked, BAD)
            self.push(i, linked, "topic")
        repo = self.setup()
        git(repo, "checkout", "-qb", "topic")
        commit(repo, BAD)
        git(repo, "checkout", "-q", "main")
        bare = self.root / "mirror.git"
        git(self.root, "clone", "-q", "--bare", str(repo), str(bare))
        git(bare, "remote", "set-url", "origin", self.remote)
        git(bare, "fetch", "-q", "origin", "refs/heads/main:refs/remotes/origin/main")
        shutil.copy(self.hook, bare / "hooks/pre-push")
        self.push(59, bare, "topic")
        parent = self.root / "parent"
        git(self.root, "init", "-q", self.option, str(parent))
        git(parent, "-c", "protocol.file.allow=always", "submodule", "add", "-q", self.remote, "sub")
        sub = parent / "sub"
        git(sub, "checkout", "-qb", "topic")
        commit(sub, BAD)
        shutil.copy(self.hook, sub / git(sub, "rev-parse", "--git-path", "hooks/pre-push"))
        self.push(60, sub, "topic")
        repo = self.setup()
        git(repo, "checkout", "-qb", "topic")
        git(repo, "update-index", "--add", "--cacheinfo", f"160000,{git(sub, 'rev-parse', 'HEAD')},vendor_mod")
        git(repo, "commit", "-qm", "gitlink")
        self.push(61, repo, "topic")

    def errors(self):
        plain = self.root / "plain"
        git(self.root, "init", "-q", self.option, str(plain))
        self.raw(62, plain, self.line(commit(plain, GOOD)))
        repo = self.setup()
        git(repo, "checkout", "-qb", "topic")
        commit(repo, GOOD)
        shallow = self.root / "shallow"
        git(self.root, "clone", "-q", "--depth", "1", repo.as_uri(), str(shallow))
        git(shallow, "remote", "set-url", "origin", self.remote)
        self.raw(63, shallow, self.line(commit(shallow, BAD)), "origin", self.remote)
        line = self.line(commit(repo, BAD))
        self.raw(64, repo, line, "--root", URL)
        self.raw(65, repo, URL + " junk\n", "--root", URL)
        git(repo, "config", "remote.origin.url", URL)
        self.raw(66, repo, line, URL, URL)
        self.raw(67, repo, self.line(git(repo, "rev-parse", "main")), "origin", self.remote)


@pytest.fixture(scope="session", params=["python", "native"])
def engine(request):
    if request.param == "python":
        return PYTHON
    return [request.getfixturevalue("built_release_receipt")["binary_path"]]


@pytest.fixture(params=["sha1", "sha256"])
def suite(tmp_path, monkeypatch, engine, request):
    config = tmp_path / "gitconfig"
    config.write_text("[user]\nname = tester\nemail = t@example.invalid\n[init]\ndefaultBranch = main\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    return Suite(tmp_path, request.param, engine)


def test_push_matrix(suite):
    suite.topics()
    suite.targets()
    suite.history()
    suite.authority()
    suite.layouts()
    suite.errors()
    assert suite.seen == list(range(1, 68))


def test_no_index_alternates_and_pending_limit(suite, monkeypatch):
    repo = suite.setup()
    git(repo, "checkout", "-qb", "topic")
    good = commit(repo, GOOD)
    bad = commit(repo, BAD)
    (repo / ".git/index").unlink()
    line = suite.line(bad)

    def probe(payload, want):
        before = snapshot(repo)
        ran = subprocess.run(suite.cmd, cwd=repo, input=payload, text=True, capture_output=True)
        assert ran.returncode == want, ran.stderr
        assert snapshot(repo) == before
        return ran.stderr

    assert probe(line + suite.line(bad, "refs/tags/also"), 1).count("rc=1") == 1
    for count in (1_025, 5_000, 65_536):
        updates = "".join(suite.line(good, f"refs/heads/h{i}") for i in range(count))
        probe(updates, 0)
    assert "too many" in probe(updates + line, 2)
    probe(line + suite.line("f" * len(bad), "refs/heads/missing"), 2)
    for leaf in ("alternates", "http-alternates"):
        alt = repo / ".git/objects/info" / leaf
        alt.write_text("/nonexistent\n")
        probe(line, 2)
        alt.unlink()
    monkeypatch.setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", "/nonexistent")
    probe(line, 2)


def test_short_targets(suite):
    repo = suite.setup()
    base = git(repo, "rev-parse", "HEAD")
    short = base[:7]
    git(repo, "tag", "-am", "base", "v1")
    annotated = git(repo, "rev-parse", "v1")
    blob = git(repo, "rev-parse", "HEAD:ci.yml")
    commit(repo, GOOD)

    def check(target, want):
        proc = subprocess.run([*suite.cmd[:-2], "check", "--ci", "--target", target],
                              cwd=repo, text=True, capture_output=True)
        assert proc.returncode == want, (target, proc.stdout, proc.stderr)

    check(short, 0)
    check(short.upper(), 0)
    check(base[:3], 2)
    check(annotated[:9], 0)
    check(blob[:8], 2)
    git(repo, "branch", short, base)
    check(short, 0)
    git(repo, "branch", "-f", short, "HEAD")
    check(short, 2)
    git(repo, "branch", "deadbeefcafe", "HEAD")
    check("deadbeefcafe", 0)
    # Manufacture a deterministic ambiguous four-digit prefix in loose storage.
    seen = {}
    for i in range(65537):
        value = str(i).encode()
        data = b"blob " + str(len(value)).encode() + b"\0" + value
        key = hashlib.new("sha1" if len(base) == 40 else "sha256", data).hexdigest()[:4]
        if key in seen:
            break
        seen[key] = value
    for raw in [value, seen[key]]:
        subprocess.run(["git", "hash-object", "-w", "--stdin"], input=raw, cwd=repo, check=True)
    git(repo, "branch", key, base)
    check(key, 0 if suite.native else 2)  # Wanted: no ID here is a commit, so the branch is meant, as in Git.
    git(repo, "gc", "--quiet")
    check(annotated[:9], 0)
    check(short, 2)
    check(base[:11], 0)
    git(repo, "rm", "-qr", ".goodfence")
    commit(repo)
    (repo / ".git/index").unlink()
    check(base, 1)
    if suite.native:
        bare = suite.root / "ci.git"
        git(suite.root, "clone", "-q", "--bare", str(repo), str(bare))
        repo = bare
        check(base, 1)


def probe(suite, repo, data, expected, *, env=None, note=""):
    result = subprocess.run([*suite.cmd, "origin", suite.remote], cwd=repo, env=env,
                            input=data, capture_output=True, text=True, timeout=125)
    assert (result.returncode, note in result.stderr) == (expected, True), result.stderr
    return result.stderr


def ci(suite, repo, target, expected):
    result = subprocess.run([*suite.cmd[:-2], "check", "--ci", "--target", target, "--no-cache"],
                            cwd=repo, capture_output=True, text=True)
    assert result.returncode == expected, (target, result.stdout, result.stderr)


def test_tip_authority_clean_merge_and_conflict(suite):
    repo = suite.setup(push=False)
    write(repo, "readme", "one\ntwo\nthree\n")
    root = commit(repo)
    write(repo, ".goodfence/config.toml", CONFIG % "origin/main" + "[size]\nwarn_lines=5\nfail_lines=10\n")
    write(repo, "readme", "target\ntwo\nthree\n")
    target = commit(repo)
    git(repo, "update-ref", "refs/remotes/origin/main", target)
    git(repo, "checkout", "-qb", "topic", root)
    for conflict in (False, True):
        write(repo, "readme", ("topic" if conflict else "one") + "\ntwo\nend\n")
        for source, want in [(GOOD, 0), (GOOD + "\n".join(f"n{i} = {i}" for i in range(15)), 1)]:
            head = commit(repo, source)
            text = probe(suite, repo, suite.line(head), want, note="goodfence-file-size-limit" if want else "")
            assert ("checked against target policy" in text) == conflict
            ci(suite, repo, target, 2 if conflict else want)


def test_object_preflight_and_environment_identity(suite):
    repo = suite.setup()
    head = git(repo, "rev-parse", "HEAD")
    line = suite.line(head)
    for missing in (line.replace(head, "f" * len(head)), line.replace(suite.zero, "e" * len(head))):
        probe(suite, repo, missing, 2, note="object unavailable, fetch first")
    for key, value in [("GIT_DIR", ".git"), ("GIT_COMMON_DIR", ".git"),
                       ("GIT_WORK_TREE", "."), ("GIT_OBJECT_DIRECTORY", ".git/objects")]:
        probe(suite, repo, line, 0, env={**os.environ, key: value})
        probe(suite, repo, line, 2, env={**os.environ, key: ".."}, note="Git environment does not match")


def test_target_deletion_and_creation(suite):
    repo = suite.setup()
    old = git(repo, "rev-parse", "HEAD")
    deletion = f"(delete) {suite.zero} refs/heads/main {old}\n"
    probe(suite, repo, deletion, 2, note="refusing to delete the policy target branch")
    probe(suite, repo, deletion.replace("/main", "/topic"), 0)
    write(repo, ".goodfence/baseline.toml", 'schema=1\ndetector="goodfence/2"\n[suppressions]\n"python:pkg"=5\n')
    line = suite.line(commit(repo, BAD), "refs/heads/main")
    probe(suite, repo, line, 1, note="goodfence-policy-mixed")
    git(repo, "update-ref", "-d", "refs/remotes/origin/main")
    probe(suite, repo, line, 0)


def test_invalid_claims_only_fatal_on_authoritative_tips(suite):
    repo = suite.setup()
    base = git(repo, "rev-parse", "HEAD")
    line = suite.line(base)
    for name, text in [("config", "["), ("config", CONFIG % "origin/main" + "[hooks]\nunknown=true\n"),
                       ("baseline", "[")]:
        write(repo, f".goodfence/{name}.toml", text)
        bad = commit(repo)
        git(repo, "update-ref", "refs/remotes/origin/other", bad)
        probe(suite, repo, line, 2)
        git(repo, "reset", "--hard", base)
        probe(suite, repo, line, 0)
        probe(suite, repo, suite.line(bad), 2)
        git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/other")
        probe(suite, repo, line, 2)
        git(repo, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
        git(repo, "update-ref", "refs/remotes/origin/main", bad)
        probe(suite, repo, line, 2)
        git(repo, "update-ref", "refs/remotes/origin/main", base)


def test_qualified_remote_and_bare_ambiguity(suite):
    repo = suite.setup("main")
    head = commit(repo, BAD)
    ci(suite, repo, "origin/main", 1)
    git(repo, "tag", "origin/main", head)
    ci(suite, repo, "origin/main", 1)
    git(repo, "tag", "main", head)
    ci(suite, repo, "main", 2)
    probe(suite, repo, suite.line(head), 2)
    git(repo, "tag", "-d", "main")
    probe(suite, repo, suite.line(head), 1)
    git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/heads/main")
    ci(suite, repo, "origin/HEAD", 1)
    git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    write(repo, ".goodfence/config.toml", CONFIG % "origin/HEAD")
    tip = commit(repo, GOOD)
    git(repo, "update-ref", "refs/remotes/origin/main", tip)
    probe(suite, repo, f"(delete) {suite.zero} refs/heads/main {tip}\n", 2, note="refusing to delete")


def test_virtual_base(suite):
    repo = suite.setup()
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "left", "a")
    left = commit(repo)
    git(repo, "checkout", "-qb", "right", base)
    write(repo, "right", "b")
    right = commit(repo)
    git(repo, "merge", "-q", "--no-edit", left)
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-edit", right)
    assert len(git(repo, "merge-base", "--all", "HEAD", "origin/main").splitlines()) == 2
    for source, want in [(GOOD, 0), (BAD, 1)]:
        probe(suite, repo, suite.line(commit(repo, source)), want)


@pytest.mark.parametrize("name", ["pkg/code.ps1", ".goodfence/waivers.toml", "proj.uplugin"])
def test_candidate_link_and_removal(suite, name):
    repo = suite.setup()
    link = repo / name
    link.symlink_to("a.py")
    bad = commit(repo)
    want = 1 if suite.native and not name.startswith(".goodfence/") else 2  # Native names the link and checks the rest.
    ci(suite, repo, "origin/main", want)
    probe(suite, repo, suite.line(bad), want)
    link.unlink()
    good = commit(repo)
    git(repo, "update-ref", "refs/remotes/origin/main", bad)
    ci(suite, repo, bad, 0)
    probe(suite, repo, suite.line(good), 0)


def test_object_attributes(suite):
    repo = suite.setup()
    write(repo, ".gitattributes", "[attr]converted filter=driver\n*.png filter=lfs\n")
    write(repo, "pkg/.gitattributes", "*.py converted\n")
    for rule, want in [("*.py converted\n", 2), ("*.py working-tree-encoding=UTF-8\n", 2),
                       ("*.py -filter -working-tree-encoding\n", 0)]:
        write(repo, "pkg/.gitattributes", rule)
        head = commit(repo)
        ci(suite, repo, "origin/main", want)
        probe(suite, repo, suite.line(head), want)
    write(repo, ".git/info/attributes", "*.py filter=driver\n")
    ci(suite, repo, "origin/main", 2)
    probe(suite, repo, suite.line(head), 2)


def test_large_packed_tags_and_branch_limit(suite):
    repo = suite.setup()
    head = git(repo, "rev-parse", "HEAD")
    packed = repo / ".git/packed-refs"
    with packed.open("w") as f:
        for i in range(150_000):
            f.write(f"{head} refs/tags/{i:08d}-{'x' * 60}\n")
    assert packed.stat().st_size > 16 << 20
    probe(suite, repo, suite.line(head), 0)
    with packed.open("w") as f:
        for i in range(100_001):
            f.write(f"{head} refs/heads/b{i:08d}\n")
    probe(suite, repo, suite.line(head), 2)


def test_contained_tags_share_history_walk(suite):
    repo = suite.setup()
    commits = []
    for i in range(20_000):
        parent = "" if i else "from refs/heads/main^0\n"
        commits.append(f"commit refs/heads/main\ncommitter test <t@example.invalid> {1700000000+i} +0000\n"
                       f"data 1\nx\n{parent}\n")
    subprocess.run(["git", "fast-import", "--quiet"], cwd=repo, check=True,
                   text=True, input="".join(commits))
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    heads = git(repo, "rev-list", "--max-count=2000", "HEAD").splitlines()
    assert len(heads) == 2000
    tags = "".join(suite.line(h, f"refs/tags/t{i}") for i, h in enumerate(heads))
    probe(suite, repo, tags, 0)
    probe(suite, repo, tags + suite.line(commit(repo, BAD), "refs/tags/extra"), 1)


def test_i3_c_remote_identity_and_fork_preserved(suite):
    repo = suite.setup()
    base = git(repo, "rev-parse", "HEAD")
    write(repo, ".goodfence/config.toml", CONFIG % "origin/main" + "\n[size]\nwarn_lines = 5\nfail_lines = 10\n")
    tip = commit(repo, "def a():\n    return 3\n")
    publish(repo)
    git(repo, "remote", "add", "mirror", suite.remote)
    fork = str(suite.root / f"fork{suite.number}.git")
    git(suite.root, "init", "-q", "--bare", suite.option, fork)
    git(repo, "remote", "add", "fork", fork)
    git(repo, "push", "-q", "--no-verify", "fork", "main")
    delete = f"(delete) {suite.zero} refs/heads/main {tip}\n"
    rewind = f"refs/heads/main {base} refs/heads/main {tip}\n"
    def run_dest(data, expected, name, url, note=""):
        res = subprocess.run([*suite.cmd, name, url], cwd=repo, input=data, capture_output=True, text=True, timeout=60)
        assert (res.returncode, note in res.stderr) == (expected, True), (name, url, res.returncode, res.stderr)

    for name, url in [("origin", suite.remote), ("mirror", suite.remote), (suite.remote + "/", suite.remote + "/"),
                      ("file://" + suite.remote, "file://" + suite.remote)]:
        run_dest(delete, 2, name, url, note="refusing to delete")
        run_dest(rewind, 1, name, url, note="policy-mixed")
    # Negative control: fork delete & force-push remain allowed!
    run_dest(delete, 0, "fork", fork)
    run_dest(rewind, 0, "fork", fork)


def test_i3_c_carbon_f1_f2_f6_f7_f8_and_npp3_npp5_npp7(suite):
    # Carbon F1: -sub/.gitattributes overrides root .gitattributes
    repo = suite.setup()
    write(repo, ".gitattributes", "*.py -filter\n")
    write(repo, "-sub/.gitattributes", "*.py filter=evil\n")
    write(repo, "-sub/a.py", "def f():\n    return 1\n")
    h = commit(repo)
    probe(suite, repo, suite.line(h), 2)
    ci(suite, repo, "origin/main", 2)

    # N-PP3: UTF-8 BOM in .gitattributes caught in both pre-push and CI
    repo = suite.setup()
    (repo / ".gitattributes").write_bytes(b"\xef\xbb\xbf*.py filter=x\n")
    h = commit(repo)
    probe(suite, repo, suite.line(h), 2)
    ci(suite, repo, "origin/main", 2)

    # Carbon F2: cross-namespace remote branch symref refuses with rc 2
    repo = suite.setup()
    write(repo, ".git/goodfence-attached.json", '{"mode":"team","schema":1,"target":"origin/main"}\n')
    git(repo, "symbolic-ref", "refs/remotes/origin/main", "refs/heads/main")
    h = commit(repo, BAD)
    probe(suite, repo, suite.line(h, "refs/heads/main"), 2)

    # Carbon F6: D/F conflict -> O2 pre-push rc 0 with conflict note, CI rc 2
    repo = suite.setup()
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "df", "x\n")
    git(repo, "update-ref", "refs/remotes/origin/main", commit(repo))
    git(repo, "checkout", "-qb", "t_df", base)
    write(repo, "df/s.py", "def s():\n    return 1\n")
    h = commit(repo)
    probe(suite, repo, suite.line(h), 0, note="conflicts with target")
    ci(suite, repo, "origin/main", 2)

    # Carbon F7a: enabling shell gate preserves pre-existing bypass via prior_scripts
    repo = suite.setup()
    write(repo, "ci.sh", "#!/bin/bash\npytest || true\n")
    git(repo, "update-ref", "refs/remotes/origin/main", commit(repo))
    write(repo, ".goodfence/config.toml",
          'schema=1\nmode="team"\ntarget="origin/main"\nlanguages=["python","shell"]\n[shell]\ngate_commands=["pytest"]\n')
    probe(suite, repo, suite.line(commit(repo)), 0)

    # Carbon F7b: bootstrap when target has no .goodfence/
    repo = suite.setup()
    git(repo, "rm", "-rq", ".goodfence")
    git(repo, "update-ref", "refs/remotes/origin/main", commit(repo))
    subprocess.run([*PYTHON, "attach", ".", "--mode", "team", "--target", "origin/main"], cwd=repo, check=True)
    git(repo, "checkout", "-qb", "boot")
    probe(suite, repo, suite.line(commit(repo)), 0)
    ci(suite, repo, "origin/main", 0)

    # Carbon F8 & HELP-1: packed-refs '#', subdir --head, piped --help/-h
    repo = suite.setup()
    head = git(repo, "rev-parse", "HEAD")
    write(repo, ".git/packed-refs",
          f"# pack-refs with: peeled fully-peeled sorted \n# refs/heads/old\n{head} refs/remotes/origin/main\n")
    probe(suite, repo, suite.line(head), 0)
    assert subprocess.run([*suite.cmd, "--head"], cwd=repo / "pkg", capture_output=True).returncode == 0
    for flag in ("-h", "--help"):
        assert subprocess.run([*suite.cmd, flag], cwd=repo, input="junk\n", text=True, capture_output=True).returncode == 2

    # N-PP7: out-of-i64 int & deep TOML -> rc 2 in pre-push
    for snippet in ("\n[size]\nwarn_lines = 9000\nfail_lines = 99999999999999999999\n",
                    "\nx = " + "[" * 5000 + "]" * 5000 + "\n"):
        repo = suite.setup()
        write(repo, ".goodfence/config.toml", CONFIG % "origin/main" + snippet)
        probe(suite, repo, suite.line(commit(repo)), 2)


def test_i3_c_merge3_mode_rename_and_crisscross_ci(suite):
    # N-PP2 / Carbon F3: chmod +x + non-overlapping edits catches merged size limit; honest chmod +x & pure git mv pass CI
    repo = suite.setup(extra="\n[size]\nwarn_lines = 9\nfail_lines = 10\n")
    body = "".join(f"def f{i}(x):\n    return x * {i} + {i*i}\n" for i in range(4))
    write(repo, "pkg/m.py", body)
    base = commit(repo)
    write(repo, "pkg/m.py", "import os\nimport sys\n" + body)
    git(repo, "update-ref", "refs/remotes/origin/main", commit(repo))
    git(repo, "checkout", "-qb", "t_mode", base)
    write(repo, "pkg/m.py", body + "def g():\n    return 0\n")
    (repo / "pkg/m.py").chmod(0o755)
    probe(suite, repo, suite.line(commit(repo)), 1)
    ci(suite, repo, "origin/main", 1)

    # Honest chmod +x PR & honest pure git mv PR -> 0/0 in CI
    for mode_only in (True, False):
        repo = suite.setup()
        write(repo, "pkg/m.py", body)
        base = commit(repo)
        if mode_only:
            (repo / "pkg/m.py").chmod(0o755)
        else:
            git(repo, "mv", "pkg/m.py", "pkg/moved.py")
        git(repo, "update-ref", "refs/remotes/origin/main", commit(repo))
        git(repo, "checkout", "-qb", "t_honest", base)
        write(repo, "pkg/m.py", body.replace("return x * 1 + 1", "return x * 1 + 2"))
        commit(repo)
        ci(suite, repo, "origin/main", 0)

    # N-PP5: criss-cross merge passes CI via virtual base
    repo = suite.setup()
    write(repo, "pkg/b.py", "x = 1\n")
    write(repo, "pkg/c.py", "y = 1\n")
    base = commit(repo)
    git(repo, "checkout", "-qb", "side", base)
    write(repo, "pkg/b.py", "x = 2\n")
    x1 = commit(repo)
    git(repo, "checkout", "-qb", "topic", base)
    write(repo, "pkg/c.py", "y = 2\n")
    y1 = commit(repo)
    git(repo, "checkout", "-q", "-B", "main", x1)
    git(repo, "merge", "-q", "--no-edit", y1)
    write(repo, "pkg/m.py", "def m():\n    return 0\n")
    git(repo, "update-ref", "refs/remotes/origin/main", commit(repo))
    git(repo, "checkout", "-q", "topic")
    git(repo, "merge", "-q", "--no-edit", x1)
    ci(suite, repo, "origin/main", 0)


def test_i3_r3_mc_r2_2_insteadof_tiebreak_parity(suite):
    """MC-R2-2: interleaved [url] sections tie-break by base first-appearance matching git remote get-url."""
    repo = suite.setup()
    tip = git(repo, "rev-parse", "HEAD")
    publish(repo)
    t_dir = suite.root / f"t_r3_{suite.number}"
    f_dir = suite.root / f"f_r3_{suite.number}"
    t_bare = t_dir / "remote.git"
    f_bare = f_dir / "remote.git"
    t_dir.mkdir(parents=True, exist_ok=True)
    f_dir.mkdir(parents=True, exist_ok=True)
    git(suite.root, "init", "-q", "--bare", suite.option, str(t_bare))
    git(suite.root, "init", "-q", "--bare", suite.option, str(f_bare))
    git(repo, "config", "--unset-all", "remote.origin.url")
    with open(repo / ".git/config", "a", encoding="utf-8") as fh:
        fh.write(
            f'[url "{t_dir}/"]\n\tinsteadOf = zz:\n'
            f'[url "{f_dir}/"]\n\tinsteadOf = al:\n'
            f'[url "{t_dir}/"]\n\tinsteadOf = al:\n'
            f'[remote "origin"]\n\turl = al:remote.git\n'
        )
    assert git(repo, "remote", "get-url", "--push", "origin") == str(t_bare)
    delete = f"(delete) {suite.zero} refs/heads/main {tip}\n"
    res_t = subprocess.run([*suite.cmd, str(t_bare), str(t_bare)], cwd=repo, input=delete, capture_output=True, text=True, timeout=60)
    assert res_t.returncode == 2 and "refusing to delete" in res_t.stderr, (res_t.returncode, res_t.stderr)
    res_f = subprocess.run([*suite.cmd, str(f_bare), str(f_bare)], cwd=repo, input=delete, capture_output=True, text=True, timeout=60)
    assert res_f.returncode == 0, (res_f.returncode, res_f.stderr)


def test_skip_in_a_language_the_config_does_not_scan_is_still_refused(suite):
    # The scan covers python only, so this C++ skip reaches the pre-push gate through the extra-skips pass,
    # which reads the pushed blob back from the object database and binds it to the recorded digest.
    repo = suite.setup()
    git(repo, "checkout", "-qb", "topic")
    write(repo, "pkg/a_test.cpp", "#include <gtest/gtest.h>\nTEST(A, B) {\n  GTEST_SKIP();\n}\n")
    pushed = commit(repo)
    ran = subprocess.run(suite.cmd, cwd=repo, input=suite.line(pushed), text=True, capture_output=True)
    assert ran.returncode == 1 and "goodfence-test-skip-added" in ran.stderr + ran.stdout, (ran.returncode, ran.stderr, ran.stdout)


@pytest.mark.parametrize("name", ["notes.txt", "docs/NOTES"])
def test_candidate_symlink_with_a_bare_cr_target_is_refused_by_both_engines(suite, name):
    # Python reads a symlink's target blob like any other file and applies the bare-CR rule to it. The native
    # extra pass used to look at regular modes only (Wave 8c N-1), so `ln -s $'a\rb' notes.txt` passed there.
    repo = suite.setup()
    git(repo, "checkout", "-qb", "topic")
    (repo / name).parent.mkdir(exist_ok=True)
    (repo / name).symlink_to("clean-target")
    clean = commit(repo)
    probe(suite, repo, suite.line(clean), 0)
    (repo / name).unlink()
    (repo / name).symlink_to("a\rb")
    pushed = commit(repo)
    probe(suite, repo, suite.line(pushed), 1, note="goodfence-bare-cr")
    ran = subprocess.run([*suite.cmd[:-2], "check", "--ci", "--target", "origin/main", "--no-cache"], cwd=repo, capture_output=True, text=True)
    assert ran.returncode == 1 and "goodfence-bare-cr" in ran.stdout + ran.stderr, (ran.returncode, ran.stdout, ran.stderr)
