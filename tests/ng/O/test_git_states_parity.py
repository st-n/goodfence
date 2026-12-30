"""Both CLIs give the same answer in converted checkouts, for moved targets and in the states of a repository."""

import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import zlib

import pytest

from tests._kit import git_commit_all, git_init_and_commit, git_run

# A small policy and a small test for the cases below.
POLICY = {
    ".goodfence/config.toml": 'schema = 1\nmode = "team"\ntarget = "main"\n',
    ".goodfence/baseline.toml": 'schema = 1\ndetector = "goodfence/2"\n[suppressions]\n',
}
INTRO = "".join(f"line {i}\n" for i in range(1, 31))
SKIP = "import pytest\n@pytest.mark.skip()\n"
TEST = "def test_demo():\n    assert True\n"


def edit(text, **lines):
    rows = text.splitlines(keepends=True)
    for key, value in lines.items():
        rows[int(key[1:]) - 1] = value
    return "".join(rows)


def diverge(repo, base, main, topic):
    """`main` and `topic` map a path to its new text, or to None to delete it."""
    git_init_and_commit(repo, {**POLICY, **base})
    git_run(repo, "switch", "-qc", "topic")
    for branch, files in (("topic", topic), ("main", main)):
        git_run(repo, "switch", "-q", branch)
        for path, text in files.items():
            if text is None:
                (repo / path).unlink()
            else:
                (repo / path).parent.mkdir(parents=True, exist_ok=True)
                (repo / path).write_text(text)
        git_commit_all(repo, branch)
    git_run(repo, "switch", "-q", "topic")


# A checkout that Git calls clean is clean here, whatever Git converted on the way out.
SKIPPED = "import pytest\n\n@pytest.mark.skip(reason='old')\ndef test_old():\n    assert True\n\ndef test_a():\n    assert True\n"
LFS = "version https://git-lfs.github.com/spec/v1\n"
POINTER = f"{LFS}oid sha256:{'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'}\nsize 3\n"
KEEP = "/.goodfence/*.toml -text\n"


def clone(tmp_path, files, *config, raw=None):
    seed, repo = tmp_path / "seed", tmp_path / "repo"
    git_init_and_commit(seed, {**POLICY, **files})
    for path, data in (raw or {}).items():
        (seed / path).write_bytes(data)
    if raw:
        git_commit_all(seed, "raw")
    git_run(tmp_path, "clone", "-q", *(part for item in config for part in ("--config", item)), str(seed), str(repo))
    git_run(repo, "config", "user.name", "Test Dev")
    git_run(repo, "config", "user.email", "dev@example.com")
    assert not git_run(repo, "status", "--porcelain").stdout
    return repo


def check(repo, native, *args):
    """`(exit code, [(rule, file)])` of Python, then native with an empty cache, a warm one and none."""
    out = []
    env = {**os.environ, "GOODFENCE_STATE_DIR": str(repo.parent / "state")}
    for cli in ([sys.executable, "-P", "-m", "goodfence", "check"], *[[native, "check", *x] for x in ([], [], ["--no-cache"])]):
        p = subprocess.run([*cli, "--json", "--root", repo, *args], text=True, capture_output=True, timeout=60, env=env)
        findings = json.loads(p.stdout)["findings"] if p.stdout else []
        out.append((p.returncode, [(f["rule"], f["file"]) for f in findings] or p.stderr))
    return out


def same(results, code):
    assert [r[0] for r in results] == [code] * 4, results
    if code == 1:
        assert all(r[1] == results[0][1] for r in results), results


CLEAN_CHECKOUTS = {
    "crlf": ({"tests/test_a.py": SKIPPED, "notes.md": "a\nb\n", "tests/a.rb": "a\n"}, ["core.autocrlf=true"]),
    "eol-attribute": ({"tests/test_a.py": SKIPPED, ".gitattributes": "* text eol=crlf\n"}, []),
    "crlf-with-kept-policy": ({"tests/test_a.py": SKIPPED, ".gitattributes": KEEP}, ["core.autocrlf=true"]),
    "lfs-pointer": ({"tests/test_a.py": SKIPPED, "a.psd": POINTER, ".gitattributes": "*.psd filter=lfs diff=lfs merge=lfs -text\n"}, []),
    "lfs-macro": ({"a.psd": POINTER, ".gitattributes": "[attr]lfs filter=lfs diff=lfs merge=lfs -text\n*.psd lfs\n"}, []),
    "ident": ({"tests/test_a.py": SKIPPED + "# $Id$\n", "a.txt": "v $Id$\n", ".gitattributes": "*.txt ident\n*.py ident\n"}, []),
    "encoding": ({"a.txt": "x\n", ".gitattributes": ""}, []),
    "unknown-filter": ({"a.key": "secret\n", ".gitattributes": "*.key filter=git-crypt diff=git-crypt\n"}, []),
    "merge-attribute": ({"CHANGELOG.md": "a\n", ".gitattributes": "CHANGELOG.md merge=union\n*.lock merge=ours\n"}, []),
}


@pytest.mark.parametrize("case", CLEAN_CHECKOUTS)
def test_clean_checkout_passes(tmp_path, shared_native_cli, case):
    files, config = CLEAN_CHECKOUTS[case]
    raw = {".gitattributes": b"*.txt working-tree-encoding=UTF-16LE\n", "a.txt": "h\u00e9\n".encode("utf-16-le")} if case == "encoding" else None
    repo = clone(tmp_path, files, *config, raw=raw)
    same(check(repo, shared_native_cli), 0)


def test_smudged_lfs_file_is_clean(tmp_path, shared_native_cli):
    repo = clone(tmp_path, {"a.psd": POINTER, ".gitattributes": "*.psd filter=lfs diff=lfs merge=lfs -text\n"})
    (repo / "a.psd").write_bytes(b"abc")  # The content behind the pointer, as `git lfs checkout` writes it.
    same(check(repo, shared_native_cli), 0)


@pytest.mark.parametrize("config", ["core.autocrlf=true", "core.autocrlf=false"])
def test_edits_in_a_converted_checkout_are_still_seen(tmp_path, shared_native_cli, config):
    attributes = "" if config.endswith("true") else "*.py text eol=crlf\n*.rb text eol=crlf\n"
    repo = clone(tmp_path, {"tests/test_a.py": SKIPPED, ".gitattributes": attributes + "\n"}, config)
    path = repo / "tests/test_a.py"
    clean = path.read_bytes()
    assert b"\r\n" in clean
    path.write_bytes(clean + b"\r\ndef test_b():\r\n    assert len('ab') == 2\r\n")
    same(check(repo, shared_native_cli), 0)
    path.write_bytes(clean.replace(b"def test_a", b"@pytest.mark.skip\r\ndef test_a"))
    results = check(repo, shared_native_cli)
    same(results, 1)
    assert ("goodfence-test-skip-added", "tests/test_a.py") in results[0][1]
    path.write_bytes(clean.replace(b"import pytest\r\n\r\n", b"import pytest\r\n"))  # Only a line removed.
    same(check(repo, shared_native_cli), 0)
    path.write_bytes(clean.replace(b"\r\n", b"\n").replace(b"def test_a", b"@pytest.mark.skip\ndef test_a"))
    git_commit_all(repo, "skip")
    git_run(repo, "update-ref", "refs/heads/base", "HEAD~1")
    same(check(repo, shared_native_cli, "--target", "base"), 1)


def test_policy_change_beside_converted_files_is_policy_only(tmp_path, shared_native_cli):
    repo = clone(tmp_path, {"tests/test_a.py": SKIPPED, "Makefile": "test:\n\tpytest\n", ".gitattributes": KEEP}, "core.autocrlf=true")
    config = repo / ".goodfence/config.toml"
    config.write_bytes(config.read_bytes() + b"# note\n")
    same(check(repo, shared_native_cli), 0)


@pytest.mark.parametrize("attribute", ["filter=lfs", "filter=x", "working-tree-encoding=UTF-16LE"])
def test_hidden_text_of_a_monitored_file_is_refused(tmp_path, shared_native_cli, attribute):
    repo = clone(tmp_path, {"src/a.py": "x = 1\n"})
    (repo / ".gitattributes").write_text(f"src/a.py {attribute}\n")
    results = check(repo, shared_native_cli)
    same(results, 2)
    name = attribute.partition("=")[0]
    assert all(f"unsupported {name} attribute for" in r[1] for r in results[1:])


def test_no_filter_program_runs(tmp_path, shared_native_cli):
    ran = tmp_path / "ran"
    repo = clone(tmp_path, {"a.key": "k\n", "a.psd": POINTER, ".gitattributes": "*.key filter=x\n*.psd filter=lfs\n"})
    for name in ("x", "lfs"):
        for verb in ("clean", "smudge", "process"):
            git_run(repo, "config", f"filter.{name}.{verb}", f"touch {ran}")
    (repo / "a.key").write_text("changed\n")
    (repo / "a.psd").write_bytes(b"abd")
    same(check(repo, shared_native_cli), 0)
    assert not ran.exists()


# Odd but valid repositories: Git reads them, so both programs do.
def odd_repo(repo, **files):
    git_init_and_commit(repo, {**POLICY, "a.py": "def f(x):\n    return x + 1\n", **files})
    return repo


@pytest.mark.parametrize("ignore", [b"scratch.py\r", b"*.log\r\nscratch.py\r", b"scratch.py"])
@pytest.mark.parametrize("where", [".gitignore", ".git/info/exclude"])
def test_last_ignore_line_without_newline(tmp_path, shared_native_cli, ignore, where):
    repo = odd_repo(tmp_path / "repo")
    (repo / where).write_bytes(ignore)
    if where == ".gitignore":
        git_commit_all(repo, "ignore")
    (repo / "scratch.py").write_text("x = 1\n" * 3000)
    assert not git_run(repo, "status", "--porcelain").stdout
    same(check(repo, shared_native_cli), 0)


@pytest.mark.parametrize("rows, depth, over", [(120, 80, 50), (30000, 50, 40)], ids=["deep", "large"])
def test_long_delta_chain(tmp_path, shared_native_cli, rows, depth, over):
    repo = odd_repo(tmp_path / "repo")
    lines = [f"{i} {hashlib.sha256(b'%d' % i).hexdigest()}\n" for i in range(rows)]
    for k in range(depth):
        # Each version is shorter than the one before, so Git sorts and chains them the same way every time.
        row = k * rows // depth
        lines[row] = f"{row} {hashlib.sha256(b'new %d' % k).hexdigest()[1:]}\n"
        (repo / "data.txt").write_text("".join(lines))
        git_commit_all(repo, f"c{k}")
    git_run(repo, "-c", "pack.threads=1", "repack", "-adfq", f"--depth={depth}", f"--window={depth}")
    idx, = (repo / ".git/objects/pack").glob("*.idx")
    listed = [line.split() for line in git_run(repo, "verify-pack", "-v", str(idx)).stdout.splitlines()]
    deep = {row[0] for row in listed if len(row) == 7 and row[1] == "blob" and int(row[5]) > over}
    blobs = {f"HEAD~{k}": git_run(repo, "rev-parse", f"HEAD~{k}:data.txt").stdout.strip() for k in range(depth)}
    git_run(repo, "branch", "deep", next(commit for commit, blob in blobs.items() if blob in deep))
    (repo / "data.txt").write_text("".join(lines[1:]))
    same(check(repo, shared_native_cli, "--target", "deep"), 0)


@pytest.mark.parametrize("name", ["ab", "10", "1", "abc", "v1"])
def test_short_annotated_tag_as_target(tmp_path, shared_native_cli, name):
    repo = odd_repo(tmp_path / "repo")
    git_run(repo, "tag", "-a", name, "-m", "v")
    same(check(repo, shared_native_cli, "--target", name), 0)
    same(check(repo, shared_native_cli, "--ci", "--target", name), 0)


@pytest.mark.parametrize("cut", [2, 5, 40])
def test_loose_object_in_several_zlib_blocks(tmp_path, shared_native_cli, cut):
    repo = odd_repo(tmp_path / "repo")
    oid = git_run(repo, "rev-parse", "HEAD:a.py").stdout.strip()
    (repo / "a.py").write_text("def f(x):\n    return x + 2\n")
    path = repo / ".git/objects" / oid[:2] / oid[2:]
    raw = zlib.decompress(path.read_bytes())

    def stored(data, last=0):
        return bytes([last]) + struct.pack("<HH", len(data), 0xFFFF ^ len(data)) + data

    packed = b"\x78\x01" + stored(raw[:cut]) + stored(b"") * 7000 + stored(raw[cut:], 1) + struct.pack(">I", zlib.adler32(raw))
    path.chmod(0o644)
    path.write_bytes(packed)
    assert git_run(repo, "cat-file", "-t", oid).stdout == "blob\n"
    same(check(repo, shared_native_cli), 0)


# The target has moved on: both programs compare with the merge base, so work on the target is not counted.
CARGO = '[lockfiles.cargo]\nenabled = true\npaths = ["Cargo.lock"]\n'
SKIPPING = {"tests/test_a.py": SKIP + TEST}
MOVED = {
    "other-file": ({}, {"b.py": "def g():\n    return 2\n"}, {"notes.md": "x\n"}, 0),
    "skip-on-target": ({"tests/test_a.py": TEST}, SKIPPING, {"notes.md": "x\n"}, 0),
    "skip-on-branch": ({"tests/test_a.py": TEST}, {"b.py": "x = 1\n"}, SKIPPING, 1),
    "skip-on-both": ({"tests/test_a.py": TEST}, SKIPPING, SKIPPING, 1),
    "conflict": ({"notes.md": "a\n"}, {"notes.md": "b\n"}, {"notes.md": "c\n"}, 0),
    "deleted-on-target": ({"b.py": "x = 1\n"}, {"b.py": None}, {"b.py": "x = 2\n"}, 0),
    "tighter-policy": ({}, {".goodfence/config.toml": POLICY[".goodfence/config.toml"] + "[size]\nfail_lines = 900\n"}, {"notes.md": "x\n"}, 0),
    "no-policy": ({}, {"b.py": "x = 1\n"}, {"notes.md": "x\n"}, 1),  # The branch brings a policy without test counts.
}


def commit_files(repo, branch, files):
    git_run(repo, "switch", "-q", branch)
    for path, text in files.items():
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text(text)
    git_commit_all(repo, branch)


@pytest.mark.parametrize("dirty", [False, True], ids=["committed", "uncommitted"])
@pytest.mark.parametrize("case", MOVED)
def test_target_moved_on(tmp_path, shared_native_cli, case, dirty):
    base, main, topic, code = MOVED[case]
    repo = tmp_path / "repo"
    if case == "no-policy":
        git_init_and_commit(repo, {"a.py": "x = 1\n"})
        git_run(repo, "branch", "topic")
        commit_files(repo, "main", main)
        commit_files(repo, "topic", {**POLICY, **topic})
    else:
        diverge(repo, base, main, topic)
    if dirty:
        git_run(repo, "reset", "-q", "--soft", "HEAD~1")
    same(check(repo, shared_native_cli, "--target", "main"), code)


def test_stop_goes_on_when_the_target_moved(tmp_path, shared_native_cli):
    repo = tmp_path / "repo"
    diverge(repo, {"tests/test_a.py": TEST}, {"b.py": "x = 1\n"}, {"notes.md": "x\n"})
    env = {**os.environ, "GOODFENCE_STATE_DIR": str(tmp_path / "state")}
    for text, block in ((TEST, False), (SKIP + TEST, True)):
        (repo / "tests/test_a.py").write_text(text)
        for number, cli in enumerate(([sys.executable, "-P", "-m", "goodfence"], [shared_native_cli])):
            event = {"session_id": f"s{number}", "hook_event_name": "Stop", "cwd": str(repo), "stop_hook_active": False}
            p = subprocess.run([*cli, "hook", "stop", "--host", "claude"], cwd=repo, env=env, timeout=60,
                               input=json.dumps(event), text=True, capture_output=True)
            answer = json.loads(p.stdout or "{}")
            assert answer.get("decision") == ("block" if block else None), (cli, p)
            assert answer.get("continue", True) and "ancestor" not in p.stderr, (cli, p)


def test_stop_takes_the_rules_of_a_target_that_moved(tmp_path, shared_native_cli):
    repo = tmp_path / "repo"
    config = POLICY[".goodfence/config.toml"]
    diverge(repo, {".goodfence/config.toml": config + 'exclude_dirs = ["gen"]\n', "gen/tests/test_a.py": TEST},
            {".goodfence/config.toml": config}, {"gen/tests/test_a.py": SKIP + TEST})
    env = {**os.environ, "GOODFENCE_STATE_DIR": str(tmp_path / "state")}
    event = {"session_id": "s", "hook_event_name": "Stop", "cwd": str(repo), "stop_hook_active": False}
    p = subprocess.run([shared_native_cli, "hook", "stop", "--host", "claude"], cwd=repo, env=env, timeout=60,
                       input=json.dumps(event), text=True, capture_output=True)
    answer = json.loads(p.stdout or "{}")
    assert answer.get("decision") == "block" and "gen/tests/test_a.py" in answer["reason"], p


@pytest.mark.parametrize("main_date, topic_date, code", [(2, 1, 1), (1, 2, 0), (1, 1, 2)], ids=["main-newer", "topic-newer", "tie"])
def test_criss_cross_uses_all_merge_bases(tmp_path, shared_native_cli, monkeypatch, main_date, topic_date, code):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {**POLICY, "tests/test_a.py": TEST})
    git_run(repo, "branch", "topic")
    for branch, date, files in (("main", main_date, {"b.py": "x = 1\n"}), ("topic", topic_date, SKIPPING)):
        monkeypatch.setenv("GIT_COMMITTER_DATE", f"200000000{date} +0000")
        commit_files(repo, branch, files)
    ids = {name: git_run(repo, "rev-parse", name).stdout.strip() for name in ("main", "topic")}
    for branch, other in (("main", ids["topic"]), ("topic", ids["main"])):
        git_run(repo, "switch", "-q", branch)
        git_run(repo, "merge", "-q", "--no-ff", "--no-edit", other)
    assert set(git_run(repo, "merge-base", "--all", "main", "topic").stdout.split()) == set(ids.values())
    results = check(repo, shared_native_cli, "--target", "main")
    # Wanted difference: Python takes the newest base, so a date decides. Native merges the bases, as Git does.
    # The skip came to both branches through the first merge, so it is not new.
    assert [r[0] for r in results[1:]] == [0] * 3, results
    if code != 2:  # Git does not document its choice between two equal dates.
        assert git_run(repo, "merge-base", "main", "topic").stdout.strip() == ids["topic" if code == 0 else "main"]
        assert results[0][0] == code, results


# Wanted difference: Python takes the rules of the merge base, native those of the target, and says so in one line.
@pytest.mark.parametrize("change, code", [("policy-new-on-target", 0), ("cargo-on-target", 0), ("broken-on-target", 2), ("unrelated", 2)])
def test_moved_target_with_another_policy(tmp_path, shared_native_cli, change, code):
    repo = tmp_path / "repo"
    if change == "policy-new-on-target":
        git_init_and_commit(repo, {"a.py": "x = 1\n"})
        git_run(repo, "branch", "topic")
        commit_files(repo, "main", POLICY)
        commit_files(repo, "topic", {**POLICY, "b.py": "x = 1\n"})
    elif change == "unrelated":
        git_init_and_commit(repo, POLICY)
        git_run(repo, "checkout", "-q", "--orphan", "topic")
        git_commit_all(repo, "topic")
    else:
        config = POLICY[".goodfence/config.toml"] + (CARGO if change == "cargo-on-target" else "mode = 7\n")
        diverge(repo, {}, {".goodfence/config.toml": config}, {"notes.md": "x\n"})
    results = check(repo, shared_native_cli, "--target", "main")
    assert [r[0] for r in results[1:]] == [code] * 3, results
    assert code == 0 or all("merge" in r[1] and "main" in r[1] for r in results[1:]), results


# For Git a link is data and is never followed. Only a link with the name of a source or policy file is refused.
LINKS = {
    "folder": ("D", "docs"), "trailing-slash": ("D", "docs/"), "absolute": ("D", "/usr/share/doc"), "dangling": ("D", "missing"),
    "outside": ("D", "../../x"), "itself": ("D", "D"), "system-file": ("pw", "/etc/passwd"), "not-utf-8": ("D", b"caf\xe9"),
    "in-a-folder": ("docs/up", ".."), "instead-of-a-folder": ("old", "/usr/share/doc"), "instead-of-a-file": ("notes.md", "docs"),
}


@pytest.mark.parametrize("state", ["untracked", "committed", "on-target"])
@pytest.mark.parametrize("case", LINKS)
def test_links_are_data(tmp_path, shared_native_cli, case, state):
    name, target = LINKS[case]
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {**POLICY, "a.py": "x = 1\n", "docs/x.md": "x\n", "old/a.md": "x\n", "notes.md": "x\n"})
    git_run(repo, "switch", "-qc", "topic")
    link = repo / name
    if case == "instead-of-a-folder":
        (link / "a.md").unlink()
        link.rmdir()
    elif case == "instead-of-a-file":
        link.unlink()
    os.symlink(target, os.fsencode(link) if isinstance(target, bytes) else link)
    if state != "untracked":
        git_commit_all(repo, "link")
    if state == "on-target":
        git_run(repo, "branch", "-f", "main", "topic")
    same(check(repo, shared_native_cli), 0)


@pytest.mark.parametrize("name", ["b.py", "a.py", ".goodfence/waivers.toml", "Makefile"])
@pytest.mark.parametrize("target", ["docs", "docs/x.md", "/etc/passwd"])
def test_a_link_with_a_monitored_name_is_refused(tmp_path, shared_native_cli, name, target):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {**POLICY, "a.py": "x = 1\n", "docs/x.md": "x\n"})
    (repo / name).unlink(missing_ok=True)
    (repo / name).symlink_to(target)
    results = check(repo, shared_native_cli)[1:]
    if name.startswith(".goodfence/"):
        assert [(code, name in text) for code, text in results] == [(2, True)] * 3  # No answer without a policy.
        return
    # Wanted difference: Python accepts such a link until it is committed. Native says so at once, and checks the rest.
    assert results == [(1, [("goodfence-entry-unreadable", name)])] * 3


# Files that the user ignores in every repository. Git, and so Python, reads them.
IGNORED = {
    "default-file": ("", {".config/git/ignore": ".idea/\n"}),
    "xdg-file": ("", {"xdg/git/ignore": ".idea/\n"}),
    "setting": ("[core]\n\texcludesFile = {home}/ig\n", {"ig": ".idea/\n"}),
    "setting-in-home": ("[core]\n\texcludesFile = ~/ig\n", {"ig": ".idea/\n"}),
    "setting-replaces-default": ("[core]\n\texcludesFile = {home}/ig\n", {"ig": "x\n", ".config/git/ignore": ".idea/\n"}),
    "setting-names-no-file": ("[core]\n\texcludesFile = {home}/none\n", {}),
    "included-setting": ("[include]\n\tpath = more\n", {"more": "[core]\n\texcludesFile = ~/ig\n", "ig": ".idea/\n"}),
    "xdg-config": ("", {"xdg/git/config": "[core]\n\texcludesFile = ~/ig\n", "ig": ".idea/\n"}),
    "repository-wins": ("", {".config/git/ignore": ".idea/\n", "../repo/.gitignore": "!.idea/\n"}),
    "info-exclude-wins": ("", {".config/git/ignore": ".idea/\n", "../repo/.git/info/exclude": "!.idea/\n"}),
}


def with_home(tmp_path, monkeypatch, config, files, xdg=False, untracked=True):
    """A repository, by default with an untracked `.idea/a.py` that would block, and a home folder with these Git settings."""
    home, repo = tmp_path / "home", tmp_path / "repo"
    git_init_and_commit(repo, {**POLICY, "a.py": "x = 1\n"})
    home.mkdir(mode=0o700)
    for path, text in {".gitconfig": config.format(home=home), **files, **({"../repo/.idea/a.py": "y = 1  # noqa\n"} if untracked else {})}.items():
        (home / path).parent.mkdir(parents=True, exist_ok=True)
        (home / path).write_text(text)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    if xdg:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "xdg"))
    else:
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    return repo


@pytest.mark.parametrize("case", IGNORED)
def test_user_wide_ignore_file(tmp_path, shared_native_cli, monkeypatch, case):
    config, files = IGNORED[case]
    repo = with_home(tmp_path, monkeypatch, config, files, xdg="xdg" in case)
    seen = ".idea" in git_run(repo, "status", "--porcelain").stdout
    results = check(repo, shared_native_cli)
    if case == "included-setting":  # Wanted difference: Python refuses every include (2). Many people use one.
        assert [r[0] for r in results] == [2, 0, 0, 0], results
    else:
        same(results, int(seen))


@pytest.mark.parametrize("condition, setting, code", [
    ("gitdir:repo/", "excludesFile = ~/ig", 0), ("onbranch:main", "pager = less", 1), ("gitdir:/none/", "excludesFile = ~/ig", 1),
    ("hasconfig:remote.*.url:x", "excludesFile = ~/ig", 2),
])
def test_conditional_include_in_the_user_settings(tmp_path, shared_native_cli, monkeypatch, condition, setting, code):
    # Native judges the condition as Git does, or says that it cannot. Python refuses every include.
    config = f'[includeIf "{condition}"]\n\tpath = more\n'
    repo = with_home(tmp_path, monkeypatch, config, {"more": f"[core]\n\t{setting}\n", "ig": ".idea/\n"})
    results = check(repo, shared_native_cli)
    assert [r[0] for r in results] == [2, code, code, code], results
    assert code != 2 or "cannot judge the condition" in results[1][1]


def test_user_wide_ignore_file_through_a_link(tmp_path, shared_native_cli, monkeypatch):
    repo = with_home(tmp_path, monkeypatch, "", {"dotfiles/ignore": ".idea/\n", ".config/git/other": ""})
    (tmp_path / "home/.config/git/ignore").symlink_to("../../dotfiles/ignore")
    same(check(repo, shared_native_cli), 0)


# `core.autocrlf` usually stands in the settings of the user or of Git for Windows, not in the repository.
@pytest.mark.parametrize("own, repository, clean", [("true", "", True), ("input", "", True), ("", "", False), ("true", "false", False), ("false", "true", True)])
def test_line_ends_from_the_user_settings(tmp_path, shared_native_cli, monkeypatch, own, repository, clean):
    repo = with_home(tmp_path, monkeypatch, f"[core]\n\tautocrlf = {own}\n" if own else "", {}, untracked=False)
    commit_files(repo, "main", {"tests/test_a.py": SKIPPED})
    if repository:
        git_run(repo, "config", "core.autocrlf", repository)
    (repo / "tests/test_a.py").write_bytes(SKIPPED.replace("\n", "\r\n").encode())
    assert (not git_run(repo, "diff", "--stat").stdout) == clean
    # Turned line ends are no finding of their own. Beside a looser policy they are one, if Git calls the file changed.
    # Wanted difference: Python reads this setting from the repository only, and so counts every line as new.
    assert [r[0] for r in check(repo, shared_native_cli)[1:]] == [0] * 3
    (repo / ".goodfence/config.toml").write_text(POLICY[".goodfence/config.toml"] + 'exclude_dirs = ["generated"]\n')
    assert [r[0] for r in check(repo, shared_native_cli)[1:]] == [0 if clean else 1] * 3


# States of a repository in daily work. Git and Python decide them, so native does, too.
def conflict(repo):
    commit_files(repo, "main", {"notes.md": "a\n"})
    git_run(repo, "switch", "-qc", "topic", "HEAD~1")
    commit_files(repo, "topic", {"notes.md": "b\n"})
    assert subprocess.run(["git", "merge", "-q", "main"], cwd=repo, capture_output=True).returncode == 1


def deleted_by_them(repo):
    (repo / "notes.md").unlink()
    git_commit_all(repo, "delete")
    git_run(repo, "switch", "-qc", "topic", "HEAD~1")
    commit_files(repo, "topic", {"notes.md": "b\n"})
    assert subprocess.run(["git", "merge", "-q", "main"], cwd=repo, capture_output=True).returncode == 1


def add_later(repo):
    (repo / "new.py").write_bytes(b"x = 1\r\n")
    git_run(repo, "add", "-N", "new.py")


def socket_file(repo):
    here = os.getcwd()
    os.chdir(repo)  # The path of a socket must be short.
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.bind("s.sock")
    finally:
        os.chdir(here)


def git_steps(*steps):
    return lambda repo: [git_run(repo, *step) for step in steps] and None


STATES = {
    "conflict": conflict, "conflict-with-deletion": deleted_by_them, "add-later": add_later, "socket": socket_file,
    "fifo": lambda repo: os.mkfifo(repo / "p.py"),
    "no-index-checksum": git_steps(("config", "index.skipHash", "true"), ("read-tree", "HEAD")),
    "many-files": git_steps(("config", "feature.manyFiles", "true"), ("read-tree", "HEAD"), ("status",)),
    "assume-unchanged": git_steps(("update-index", "--assume-unchanged", "notes.md")),
}


@pytest.mark.parametrize("work", ["clean", "skip-added"])
@pytest.mark.parametrize("state", STATES)
def test_state_of_the_repository(tmp_path, shared_native_cli, state, work):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {**POLICY, "notes.md": "x\n", "tests/test_a.py": TEST})
    STATES[state](repo)
    if work == "skip-added":
        (repo / "tests/test_a.py").write_text(SKIP + TEST)
    same(check(repo, shared_native_cli), int(work == "skip-added"))


def test_a_skip_in_a_conflict_is_seen(tmp_path, shared_native_cli):
    repo = tmp_path / "repo"
    diverge(repo, {"tests/test_a.py": TEST}, {"tests/test_a.py": TEST + "# main\n"}, {"tests/test_a.py": SKIP + TEST + "# topic\n"})
    assert subprocess.run(["git", "merge", "-q", "main"], cwd=repo, capture_output=True).returncode == 1
    (repo / "tests/test_a.py").write_text(SKIP + TEST)  # Solved in the file, not yet added.
    same(check(repo, shared_native_cli), 1)


def test_an_edit_behind_assume_unchanged_is_seen(tmp_path, shared_native_cli):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {**POLICY, "tests/test_a.py": TEST})
    git_run(repo, "update-index", "--assume-unchanged", "tests/test_a.py")
    (repo / "tests/test_a.py").write_text(SKIP + TEST)
    # Wanted difference: Git hides the edit, and Python passes. Native reads the file.
    assert [r[0] for r in check(repo, shared_native_cli)] == [0, 1, 1, 1]
