"""Where native cannot decide it names the cause, and what the settings of a layer or a linter mean to both programs."""

import errno
import json
import os
import subprocess
import sys

import pytest

from tests._kit import both, git_init_and_commit, git_run, git_stage_blob, policy_repo, stop_mixed_repo
from tests.ng.O.test_git_states_parity import POLICY, TEST, check, diverge, git_steps


# Where native cannot decide, it names the cause and a way out.
def nested(repo):
    git_init_and_commit(repo / "other", {"b.py": "x = 1\n"})


def borrow(repo):
    git_run(repo.parent, "clone", "-q", "--bare", str(repo), "lender")
    for path in (repo / ".git/objects").glob("??/*"):
        path.unlink()
    (repo / ".git/objects/info/alternates").write_text(f"{repo.parent}/lender/objects\n")


READ = {
    "sparse-checkout": git_steps(("sparse-checkout", "set", "tests")),
    "split-index": git_steps(("update-index", "--split-index")),
    "reftable": git_steps(("refs", "migrate", "--ref-format=reftable")),
    "shallow": lambda repo: (repo / ".git/shallow").write_text(git_run(repo, "rev-parse", "HEAD").stdout),
    "include": git_steps(("config", "includeIf.gitdir:/x/.path", "/none")),
    "setting": git_steps(("config", "core.attributesFile", "/none")),
}


@pytest.mark.parametrize("state", READ)
def test_a_form_of_git_that_native_reads_hides_nothing(tmp_path, shared_native_cli, state):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {**POLICY, "notes.md": "x\n", "tests/test_a.py": TEST})
    if state == "reftable" and subprocess.run(["git", "refs", "migrate", "--ref-format=reftable", "--dry-run"], cwd=repo, capture_output=True).returncode:
        return  # This Git has no reftable, so nobody can have such a repository here.
    READ[state](repo)
    assert [r[0] for r in check(repo, shared_native_cli)[1:]] == [0] * 3
    (repo / "tests/test_a.py").write_text("import pytest\n@pytest.mark.skip()\n" + TEST)
    results = check(repo, shared_native_cli)[1:]
    assert results == [(1, [("goodfence-test-skip-added", "tests/test_a.py")])] * 3


def non_utf8_name(repo):
    name = b"caf\xe9.txt"
    try:
        open(os.fsencode(repo) + b"/" + name, "w").close()
    except OSError as exc:
        if exc.errno not in (errno.EILSEQ, errno.EINVAL):
            raise
        # APFS rejects the name. Without the sparse bit, the missing file looks deleted.
        git_stage_blob(repo, name)
        git_run(repo, "-c", "core.precomposeunicode=false", "update-index", "--skip-worktree", os.fsdecode(name))


REFUSED = {
    "alternates": (borrow, "git repack -ad"),
    "nested-checkout": (nested, "other"),
    "file-name": (non_utf8_name, "caf\\xe9.txt"),
    "ignore-link": (lambda repo: (repo / ".gitignore").symlink_to("notes.md"), ".gitignore"),
    "policy-conflict": (None, "`.goodfence/config.toml`"),
}


@pytest.mark.parametrize("state", REFUSED)
def test_a_refusal_names_the_cause_and_a_way_out(tmp_path, shared_native_cli, state):
    change, text = REFUSED[state]
    repo = tmp_path / "repo"
    config = POLICY[".goodfence/config.toml"]
    if state == "policy-conflict":
        diverge(repo, {}, {".goodfence/config.toml": config + "# a\n"}, {".goodfence/config.toml": config + "# b\n"})
        assert subprocess.run(["git", "merge", "-q", "main"], cwd=repo, capture_output=True).returncode == 1
        (repo / ".goodfence/config.toml").write_text(config)
    else:
        git_init_and_commit(repo, {**POLICY, "notes.md": "x\n", "tests/test_a.py": TEST})
        change(repo)
    results = check(repo, shared_native_cli)[1:]
    if state in ("nested-checkout", "file-name", "ignore-link"):  # A single path stops nothing else: it is a finding.
        assert results == [(1, [("goodfence-entry-unreadable", text)])] * 3
        return
    assert [r[0] for r in results] == [2] * 3, results
    assert all(text in r[1] for r in results), results
    if text.startswith("git "):
        git_run(repo, *text.split()[1:])
        (repo / ".git/objects/info/alternates").unlink()
        assert [r[0] for r in check(repo, shared_native_cli)[1:]] == [0] * 3


_CHECK = ("check", "--ci", "--target", "main", "--root", ".")
_EDIT = {"a.py": "def f(a):\n    return a + 1\n"}
_LAYER = ('schema = 1\nlanguages = ["python", "%s"]\n[[layers.forbid]]\nid = "r"\nlangs = ["%s"]\nfrom = ["m/**"]\n'
          'to_external = ["%s"]\nreason = "r"\n')


@pytest.mark.parametrize("lang,name,form", [
    ("csharp", "System.Net.Http", "`ns:System.Net`"), ("csharp", "ns:", "`ns:"), ("csharp", "ns:System..Net", "`asm:"),
    ("csharp", "dll:nunit", "`dll:Name.dll`"), ("csharp", "NS:System", "`ns:"), ("csharp", "asm:a/b", "`asm:"),
    ("jsts", "~react", "`react`"), ("jsts", "_react", "`react`"), ("jsts", "-react", "`react`"), ("jsts", "react/jsx", "`@scope/name`"),
    ("jsts", "@scope", "`@scope/name`"), ("rust", "serde::de", "`serde`"), ("python", "os.path", "`requests`"),
])
def test_name_that_no_import_can_have_is_refused(tmp_path, shared_native_cli, lang, name, form):
    """The rule would forbid nothing, without a word."""
    policy_repo(tmp_path / "repo", _LAYER % (lang, lang, name), change=_EDIT)
    python, (rc, out, _) = both(shared_native_cli, tmp_path / "repo", *_CHECK, "--json")
    assert (python[0], rc) == (1, 1)
    [finding] = json.loads(out)["findings"]
    assert "`layers.forbid (r).to_external`" in finding["actual"] and form in finding["actual"], finding


@pytest.mark.parametrize("lang,name,path,text", [
    ("csharp", "ns:System.Net.Http", "m/A.cs", "using System.Net.Http;\nclass A {}\n"),
    ("jsts", "react", "m/a.ts", 'import React from "react";\n'),
    ("jsts", "@scope/name", "m/a.ts", 'import x from "@scope/name/sub";\n'),
    # npm keeps the upper case of old packages. Python has no form for them.
    ("jsts", "JSONStream", "m/a.ts", 'import x from "JSONStream";\n'),
    ("python", "requests", "m/a.py", "import requests.auth\n"),
])
def test_name_with_the_right_form_forbids_the_import(tmp_path, shared_native_cli, lang, name, path, text):
    policy_repo(tmp_path / "repo", _LAYER % (lang, lang, name), {"m/README": ""}, {path: text})
    rc, out, err = both(shared_native_cli, tmp_path / "repo", *_CHECK, "--json")[1]
    assert rc == 1, out + err
    assert [f["rule"] for f in json.loads(out)["findings"]] == ["goodfence-layer-forbidden"], out


@pytest.mark.parametrize("path,text", [
    pytest.param(".eslintrc.json", '{"rules": {"max-len": ["error", %s]}}\n', id="eslint"),
    pytest.param("tsconfig.json", '{"compilerOptions": {"maxNodeModuleJsDepth": %s}}\n', id="tsconfig"),
    pytest.param(".eslintrc.yml", "rules:\n  max-len: %s\n", id="yaml"),
])
@pytest.mark.parametrize("old,new", [
    ("1e400", "-1e400"), ("1e400", "1e401"), ("1e400", '"1e400"'), ("18446744073709551616", "18446744073709551617"),
    ("1e400", r'"\u0000number beyond the range of a float"'), ("1e400", r'"\u00001e400"'), ("0.1", "0.10000000000000000001"),
])
def test_two_numbers_that_do_not_fit_are_two_values(tmp_path, shared_native_cli, path, text, old, new):
    policy_repo(tmp_path / "repo", "schema = 1\n", {path: text % old}, {path: text % new, **_EDIT})
    rc, out, err = both(shared_native_cli, tmp_path / "repo", *_CHECK, "--json")[1]
    assert rc == 1 and [f["rule"] for f in json.loads(out)["findings"]] == ["goodfence-policy-mixed"], out + err


@pytest.mark.parametrize("path,old,new", [
    (".eslintrc.json", '{"a": [1e2, 1.50, 1E+400, -0.0]}\n', '{"a": [100.0, 15e-1, 10e399, -0e5]} // same\n'),
    (".eslintrc.yml", "a: 1.50\nb: x\n", 'b: "x"\na: 1.5\n'),
    ("pyproject.toml", "[tool.ruff]\na = 1.50\n", "[tool.ruff]\na = 15e-1\n"),
])
def test_one_number_in_two_spellings_is_one_value(tmp_path, shared_native_cli, path, old, new):
    policy_repo(tmp_path / "repo", "schema = 1\n", {path: old}, {path: new, **_EDIT})
    assert [r[0] for r in both(shared_native_cli, tmp_path / "repo", *_CHECK)] == [0, 0]


@pytest.mark.parametrize("lang", ["cpp", "swift"])
def test_layer_rule_for_a_language_without_layers_decides_nothing(tmp_path, shared_native_cli, lang):
    policy_repo(tmp_path / "repo", (_LAYER % (lang, lang, "a.cpp")).replace("to_external", "to"), change=_EDIT)
    runs = both(shared_native_cli, tmp_path / "repo", *_CHECK)
    assert [r[0] for r in runs] == [2, 2], runs


@pytest.mark.parametrize("host", [None, "claude-code", "codex", "antigravity"])
@pytest.mark.parametrize("case,target,label,tip_index", [
    ("stale", "origin/main", "origin/HEAD -> origin/release/old", 1),
    ("stale", "origin/release/old", "origin/release/old", 1),
    ("stale", "origin/HEAD", "origin/HEAD -> origin/release/old", 1),
    ("stale", None, "origin/HEAD -> origin/release/old", 1),
    ("local", "origin/main", "origin/HEAD -> origin/main", 2),
    ("local-marker", "origin/main", "origin/HEAD -> origin/main", 2),
    ("marker", None, "origin/HEAD -> origin/main", 2),
    ("explicit-first", "origin/release", "origin/release", 1),
    ("same-tip", "origin/release", "origin/release", 2),
    ("remote-only", "main", "main", 2),
    ("local-main", "main", "main", 1),
    ("master-only", None, "origin/master", 1),
    ("direct", None, "origin/HEAD", 1), ("direct==HEAD", None, "origin/main", 2),
])
def test_policy_out_of_sync_is_never_a_clean_answer(tmp_path, shared_native_cli, case, target, label, tip_index, host):
    repo = tmp_path / "sample"
    tips = stop_mixed_repo(repo, case, target)
    hint = ("Pull or rebase, or run 'git remote set-head origin -a' if the default branch moved."
            if " -> " in label else "Check the target and pull or rebase to sync policy.")
    cause = (f"goodfence-policy-mixed: repository policy is out of sync in sample "
             f"(HEAD {tips[0][:12]} .goodfence/ differs from {label} {tips[tip_index][:12]}). {hint}")
    halt = json.dumps({"continue": False, "stopReason": f"Owner required: {cause}"}, separators=(",", ":"))
    stdout = (halt + "\n").encode() if host in ("claude-code", "codex") else b"{}\n" if host else b"goodfence: Stop refused, the reason is on stderr\n"
    stderr = f"goodfence stop hook: {cause}\n".encode()
    args = ["hook", "stop", "--host", host] if host else ["hook", "stop"]
    python, native = (
        subprocess.run([*engine, *args], cwd=repo, input=b"{}", capture_output=True, timeout=30)
        for engine in ([sys.executable, "-I", "-m", "goodfence"], [shared_native_cli]))
    assert (python.returncode, python.stdout, python.stderr) == (0 if host else 2, stdout, stderr)
    # The native hook gives the difference as a finding with its files, so no host takes it for a clean check.
    assert native.returncode == (0 if host else 2) and b"[goodfence-policy-drift] .goodfence/" in (native.stdout if host else native.stderr), native
