"""Compare live target selection against explicit commit oracles in both CLIs."""

import json
import subprocess
import sys

import pytest

from tests._kit import BASELINE, both, git_commit_all, git_init_and_commit, git_run, policy_repo, verdicts

ORIGIN_HEAD = "refs/remotes/origin/HEAD"
UNRESOLVED = ("cannot determine protected target ref: pass `--target <ref>`, set `target` in `.goodfence/config.toml`, "
              "or configure `refs/remotes/origin/HEAD` (refusing unsafe HEAD~1/@{upstream} fallback)")
MISSING = "ambiguous or missing target"
CI_REQUIRED = "`--ci` requires an explicit `--target <ref>` (cannot trust PR-controlled config target)"


@pytest.mark.parametrize("target,origin,args,error", [
    pytest.param(None, False, (), UNRESOLVED, id="unresolved"),
    pytest.param("main", False, ("--target", "nonexistent-ref-xyz"), MISSING, id="explicit-invalid"),
    pytest.param(None, False, ("--target", ORIGIN_HEAD), MISSING, id="explicit-origin-head"),
    pytest.param(ORIGIN_HEAD, False, (), MISSING, id="configured-origin-head"),
    pytest.param(None, False, ("--ci",), CI_REQUIRED, id="ci-missing"),
    pytest.param("main", False, ("--ci",), CI_REQUIRED, id="ci-with-config"),
    pytest.param(None, True, ("--ci",), CI_REQUIRED, id="ci-with-origin-head"),
    pytest.param("main", True, ("--ci", "--target", "nonexistent-ref-xyz"), MISSING, id="ci-invalid"),
    pytest.param("main", False, (), None, id="config"),
    pytest.param(None, True, (), None, id="origin-head"),
])
def test_check_target(tmp_path, shared_native_cli, target, origin, args, error):
    repo = tmp_path / "repo"
    config = 'schema = 1\nmode = "team"\n'
    if target:
        config += f'target = "{target}"\n'
    path = "tests/test_demo.py"
    test = "def test_demo():\n    assert True\n"
    base = git_init_and_commit(repo, {
        ".goodfence/config.toml": config,
        ".goodfence/baseline.toml": 'schema = 1\ndetector = "goodfence/2"\n[suppressions]\n',
        path: test,
    })
    git_run(repo, "switch", "-c", "topic")
    (repo / path).write_text("import pytest\n@pytest.mark.skip()\n" + test)
    head = git_commit_all(repo, "add a skip on topic")
    if origin:
        git_run(repo, "update-ref", "refs/remotes/origin/stable", base)
        git_run(repo, "symbolic-ref", ORIGIN_HEAD, "refs/remotes/origin/stable")
        git_run(repo, "update-ref", "refs/remotes/origin/main", head)

    def check(*args):
        results = []
        for cli in ([sys.executable, "-P", "-m", "goodfence"], [shared_native_cli]):
            p = subprocess.run([*cli, "check", "--json", "--root", repo, *args],
                               text=True, capture_output=True, timeout=30)
            assert p.stdout, p.stderr
            results.append((p.returncode, json.loads(p.stdout)))
        if error == MISSING:  # native names the target and the next step
            assert results[1][1].pop("error").startswith("missing target: no branch, tag or commit is called") and results[0][1].pop("error") == MISSING
        if head in args:  # only native says that a check against HEAD compares nothing
            assert results[1][1].pop("notices") and not results[0][1].pop("notices")
        assert results[0] == results[1]
        return results[0]

    if error:
        rc, result = check(*args)
        assert rc == 2
        assert result == {"ok": False, "hard_fail": 0, "warn": 0, "findings": [], **({} if error == MISSING else {"error": error})}
        return

    # Only two commits exist. Choosing HEAD would silently accept the new skip.
    rc, clean = check("--target", head)
    assert rc == 0 and clean["ok"] is True and clean["findings"] == []
    rc, verdict = check("--target", base)
    assert rc == 1 and verdict["ok"] is False and verdict["hard_fail"] == 1
    assert [(f["rule"], f["file"]) for f in verdict["findings"]] == [("goodfence-test-skip-added", path)]
    assert check() == (rc, verdict)


_F = "def f(a):\n    return a + 1\n"
_USE = "from app import api\n\ndef g(a):\n    return api.f(a) * 2\n"
_BODY = "".join(f"    v{i} = a * {i} + len(str(a)) - {i + 3}\n    if v{i} > a:\n        a = a + v{i}\n" for i in range(12))
_APP = {"app/__init__.py": "", "app/api.py": _F, "app/use.py": _USE}
_LOOP = {"p/__init__.py": "", "p/a.py": "import p.b\n\ndef a(x):\n    return x\n",
         "p/b.py": "import p.a\n\ndef b(x):\n    return x * 3\n", "p/c.py": "def c(x):\n    return -x\n"}
_NOQA = {"m/__init__.py": "", "m/a.py": "import os  # noqa\n\ndef z(x):\n    return x\n",
         "n/__init__.py": "", "n/b.py": "def y(x):\n    return x - 1\n"}
_TWIN = {"app/__init__.py": "", "app/c.py": _F,
         **{f"app/{n}.py": f"def {n}(a):\n{_BODY}    return a\n" for n in ("one", "two")}}
_CYCLE, _MIXED = "goodfence-cycle-new", "goodfence-policy-mixed"


@pytest.mark.parametrize("files,moves,edits,persist,rules", [
    pytest.param(_APP, {"app/api.py": "app/service.py"}, {}, False, [], id="module"),
    pytest.param(_APP, {"app/api.py": "app/service.py"}, {"app/use.py": _USE.replace("api", "service")}, False, [],
                 id="module-and-importer"),
    pytest.param(_APP, {"app": "lib"}, {}, False, [], id="package"),
    pytest.param({"src/a.ts": "export const a = 1;\n", "src/b.ts": "import {a} from './a';\nexport const z = a;\n"},
                 {"src/a.ts": "src/c.ts"}, {}, False, [], id="typescript"),
    pytest.param(_LOOP, {"p/c.py": "p/d.py"}, {}, False, [], id="beside-a-cycle"),
    pytest.param(_LOOP, {"p/c.py": "p/d.py"}, {"p/a.py": "def a(x):\n    return x\n"}, False, [], id="and-cycle-broken"),
    pytest.param(_TWIN, {"app/c.py": "app/d.py"}, {}, False, [], id="beside-a-clone"),
    pytest.param(_NOQA, {"m": "k"}, {}, True, [], id="package-persisted"),
    # A move must not carry anything past the gate.
    pytest.param(_APP, {"app/api.py": "app/service.py"},
                 {"app/service.py": "from app import use\n\n" + _F, "app/use.py": _USE.replace("api", "service")},
                 False, [_CYCLE], id="into-a-new-cycle"),
    pytest.param(_LOOP, {"p/a.py": "p/z.py"}, {"p/b.py": "import p.z\n\ndef b(x):\n    return x * 3\n"}, False, [_CYCLE],
                 id="cyclic-module"),
    pytest.param(_LOOP, {"p/c.py": "p/d.py"},
                 {"p/d.py": "import p.a\n\ndef c(x):\n    return -x\n", "p/b.py": "import p.a, p.d\n\ndef b(x):\n    return x * 3\n"},
                 False, [_CYCLE], id="acyclic-joins-cycle"),
    pytest.param(_NOQA, {"m/a.py": "n/a.py"}, {}, False, ["goodfence-suppression-grown"], id="suppression-to-other-package"),
    pytest.param(_NOQA, {"m/a.py": "m/c.py"}, {"m/d.py": "import sys  # noqa\n"}, False, ["goodfence-suppression-grown"],
                 id="with-new-suppression"),
    pytest.param(_TWIN, {"app/one.py": "app/z.py"}, {}, False, ["goodfence-clone-new", _MIXED], id="clone-member"),
    pytest.param(_TWIN, {"app/one.py": "app/z.py"}, {}, True, [], id="clone-member-persisted"),
])
def test_rename_in_baseline(tmp_path, shared_native_cli, files, moves, edits, persist, rules):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, files)
    run = [sys.executable, "-P", "-m", "goodfence"]
    subprocess.run([*run, "init", "--root", "."], cwd=repo, check=True, capture_output=True, timeout=30)
    git_commit_all(repo, "policy")
    git_run(repo, "switch", "-c", "topic")
    for old, new in moves.items():
        git_run(repo, "mv", old, new)
    for path, text in edits.items():
        (repo / path).write_text(text)
    git_commit_all(repo, "move")
    if persist:
        # Only the Python program still has this command.
        preview = subprocess.run([*run, "rekey", "--preview", "--target", "main", "--root", "."], cwd=repo, check=True,
                                 capture_output=True, timeout=30)
        (repo / ".goodfence/baseline.toml").write_bytes(preview.stdout)
        git_commit_all(repo, "persist the move")
    assert verdicts(shared_native_cli, repo) == (int(bool(rules)), rules)


_PY = '\n[[layers.forbid]]\nid = "r"\nlangs = ["python"]\nfrom = ["m/**"]\nto = ["a.py"]\nreason = "r"\n'
_BAD = "goodfence-baseline-invalid"


@pytest.mark.parametrize("config,policy,rules", [
    pytest.param("[cycles]\n", {}, [], id="empty-cycles"),
    pytest.param("languages = []\n", {}, [], id="no-language-named"),
    pytest.param('languages = ["python", ""]\n', {}, [], id="empty-language"),
    pytest.param('languages = ["swift"]\n', {}, [], id="swift"),
    pytest.param("foo = 1\n", {}, [_BAD], id="unknown-key"),
    pytest.param("[size]\nfoo = 1\n", {}, [_BAD], id="unknown-size-key"),
    pytest.param("[size]\nwarn_lines = 0\n", {}, [_BAD], id="size-zero"),
    pytest.param('[size]\ncompression = "x"\n', {}, [_BAD], id="unknown-compression"),
    pytest.param('target = ""\n', {}, [_BAD], id="empty-target"),
    pytest.param('mode = "x"\n', {}, [_BAD], id="unknown-mode"),
    pytest.param('languages = ["foo"]\n', {}, [_BAD], id="unknown-language"),
    pytest.param('[cycles]\ngate = "python"\n', {}, [_BAD], id="gate-as-text"),
    pytest.param('protected_globs = ["../x"]\n', {}, [_BAD], id="glob-outside-the-repo"),
    pytest.param(_PY + "foo = 1\n", {}, [_BAD], id="unknown-layer-key"),
    pytest.param("", {".goodfence/baseline.toml": BASELINE.replace("schema = 1", "schema = 2")}, [_BAD], id="baseline-schema"),
    pytest.param('languages = "all"\n', {}, [_BAD], id="all-languages"),
    pytest.param('target = "   "\n', {}, [_BAD], id="blank-target"),
    pytest.param(_PY.replace('"r"', '"a b"', 1), {}, [_BAD], id="space-in-rule-id"),
    pytest.param("", {".goodfence/baseline.toml": BASELINE + '[cycles."python:m"]\nmodules = 0\nin_cycle = 0\nacyclic = [""]\n'},
                 [_BAD], id="empty-module-name"),
    pytest.param("", {".goodfence/variants.toml": '\ufeffschema = 1\ndetector = "goodfence/2"\n'}, [_BAD], id="byte-order-mark"),
    pytest.param("", {".goodfence/waivers.toml": '[[waiver]]\nid = "w"\nrule = "goodfence-clone-new"\nexpires = "2027-06-01"\n'}, [_BAD], id="waiver-without-reason"),
    pytest.param("", {".goodfence/variants.toml": "schema = 2\n"}, [_BAD], id="variant-schema"),
])
def test_policy_value(tmp_path, shared_native_cli, config, policy, rules):
    """A wrong policy is a finding (exit 1) in both engines, and a policy one engine takes the other takes too."""
    policy_repo(tmp_path / "repo", "schema = 1\n" + config, policy)
    assert verdicts(shared_native_cli, tmp_path / "repo") == (int(bool(rules)), rules)


_WGSL = 'languages = ["wgsl"]\n[layers.wgsl]\n'
_LOCKS = "[lockfiles.cargo]\npaths = [%s]\n"
_EXTERNAL = _PY.replace('to = ["a.py"]', "to_external = [%s]")


@pytest.mark.parametrize("config,key,rc", [
    pytest.param('[cycles]\ngate = ["all"]\n', "cycles.gate", 1, id="all-in-a-list"),
    pytest.param('[cycles]\ngate = ["auto"]\n', "cycles.gate", 1, id="auto-in-a-list"),
    pytest.param('[cycles]\ngate = ["python", "go"]\n', "cycles.gate", 1, id="gate-language"),
    pytest.param('languages = ["python", "go"]\n', "languages", 1, id="language"),
    pytest.param(_PY.replace('"python"', '"py"'), "layers.forbid (r).langs", 1, id="layer-language"),
    pytest.param(_PY.replace("a.py", "a\\\\b"), "layers.forbid (r).to", 1, id="layer-pattern"),
    *[pytest.param(_EXTERNAL % v, "layers.forbid (r).to_external", 1, id=f"external-{n}")
      for n, v in {"empty": '""', "blank": '"  "', "two-lines": '"a\\nb"', "twice": '"os", "os"', "dotted": '"os.path"'}.items()],
    pytest.param(_WGSL + 'external_packages = [""]\n', "layers.wgsl.external_packages", 1, id="wgsl-empty"),
    pytest.param(_WGSL + 'external_packages = ["ext", "ext"]\n', "layers.wgsl.external_packages", 1, id="wgsl-twice"),
    pytest.param(_WGSL + 'package_root = "../x"\n', "layers.wgsl.package_root", 1, id="wgsl-root"),
    *[pytest.param(_LOCKS % v, "lockfiles.cargo.paths", 1, id=f"lock-{n}")
      for n, v in {"control": '"a\\n/Cargo.lock"', "drive": '"C:/Cargo.lock"', "invisible": '"a\\u200b/Cargo.lock"', "name": '"Cargo.toml"',
                   "twice": '"Cargo.lock", "Cargo.lock"', "none": ""}.items()],
    pytest.param('exclude_dirs = ["a/b"]\n', "exclude_dirs", 1, id="folder-path"),
    pytest.param('exclude_dirs = ["*.egg-info"]\n', "exclude_dirs", 1, id="folder-pattern"),
    pytest.param('vendor_globs = ["../x/**"]\n', "vendor_globs", 1, id="vendor-outside"),
    pytest.param('generated_globs = ["**.py"]\n', "generated_globs", 1, id="generated-stars"),
    pytest.param('protected_globs = ["!a/**"]\n', "protected_globs", 1, id="protected-negated"),
    pytest.param('[tests.integrity]\noracle_globs = ["C:/x"]\n', "tests.integrity.oracle_globs", 2, id="oracle-drive"),
    pytest.param('[shell]\nsource_roots = ["C:/x"]\n', "shell.source_roots", 2, id="root-drive"),
    pytest.param('[shell]\ngate_commands = [" pytest"]\n', "shell.gate_commands", 2, id="command-space"),
    pytest.param('[ci]\nrequired_commands = [""]\n', "ci.required_commands", 2, id="ci-command"),
    pytest.param('[hooks]\nallow_orphan_refs = ["gh-pages"]\n', "hooks.allow_orphan_refs", 2, id="ref"),
    pytest.param("[size]\nwarn_lines = 0\n", "size.warn_lines", 1, id="size"),
    pytest.param('mode = "x"\n', "mode", 1, id="mode"),
    pytest.param('target = " "\n', "target", 1, id="target"),
])
def test_wrong_setting_says_which_key_why_and_what_next(tmp_path, shared_native_cli, config, key, rc):
    """A value that can never match would switch a rule off without a word."""
    policy_repo(tmp_path / "repo", "schema = 1\n", change={".goodfence/config.toml": "schema = 1\n" + config})
    for ci, want in ((("--ci",), rc), ((), 2)):
        got, out, err = both(shared_native_cli, tmp_path / "repo", "check", *ci, "--target", "main", "--root", ".")[1]
        line = next((x for x in (out + err).splitlines() if f".goodfence/config.toml: `{key}`: " in x), "")
        assert got == want and len(line.partition(f"`{key}`: ")[2].split("; ")) == 2, out + err


@pytest.mark.parametrize("config", [
    'exclude_dirs = ["build", "node_modules"]\nvendor_globs = ["./third_party/**", "gen/"]\ngenerated_globs = ["**/*.pb.h", "app/[id]/x.ts"]\n'
    'protected_globs = ["app/[slug]/page.tsx", "ci.yml"]\n',
    '[cycles]\ngate = "all"\n', _EXTERNAL % '"os", "requests"', _LOCKS % '"Cargo.lock", "tools/x y/Cargo.lock"',
    _WGSL + 'package_root = "shaders"\nexternal_packages = ["ext"]\n[[layers.wgsl.package]]\nname = "lib"\nroot = "lib"\n',
    "vendor_globs = [" + ", ".join(f'"v{i}/**"' for i in range(300)) + "]\n",
], ids=["patterns", "gate", "external", "locks", "wgsl", "long-list"])
def test_usual_setting_is_accepted(tmp_path, shared_native_cli, config):
    policy_repo(tmp_path / "repo", "schema = 1\n" + config)
    rc, out, err = both(shared_native_cli, tmp_path / "repo", "check", "--ci", "--target", "main", "--root", ".")[1]
    assert rc == 0, out + err


@pytest.mark.parametrize("name,text,key", [
    pytest.param("baseline", BASELINE.replace("fence/2", "fence/9"), "detector", id="detector"),
    pytest.param("baseline", BASELINE + '[[clone_family]]\nid = "x"\ntokens = 9\nmembers = ["a.py::f", "b.py::g"]\n', "clone_family", id="family"),
    pytest.param("variants", 'schema = 1\ndetector = "goodfence/2"\n[[variant]]\ntokens = 0\nmembers = ["a", "b"]\nreason = "r"\nparity = "p"\n',
                 "variant[0].tokens", id="variant"),
    pytest.param("waivers", '[[waiver]]\nid = "w"\nrule = "goodfence-clone-new"\nreason = "r"\nexpires = "soon"\n', "waiver[0].expires", id="waiver"),
    pytest.param("waivers", '[[waiver]]\nid = "w"\nrule = "goodfence-clone-new"\nreason = "r"\nexpires = "2027-06-01"\nsymbl = "a"\n',
                 "unknown field `symbl`", id="misspelt-symbol"),
])
def test_wrong_policy_file_says_which_key_why_and_what_next(tmp_path, shared_native_cli, name, text, key):
    """A misspelt `symbol` would make a waiver for one function a waiver for all of them."""
    policy_repo(tmp_path / "repo", "schema = 1\n", change={f".goodfence/{name}.toml": text})
    rc, out, err = both(shared_native_cli, tmp_path / "repo", "check", "--ci", "--target", "main", "--root", ".")[1]
    line = next((x for x in (out + err).splitlines() if f".goodfence/{name}.toml: " in x and key in x), "")
    assert rc == 1 and "; " in line, out + err


@pytest.mark.parametrize("wrong", ["\ufeffschema = 1\n", 'schema = 1\n[size]\ncompression = "fail"\n'], ids=["byte-order-mark", "compression"])
def test_change_that_only_repairs_the_policy_passes(tmp_path, shared_native_cli, wrong):
    """Otherwise the refusal names a next step that the next check refuses too."""
    good = {".goodfence/config.toml": 'schema = 1\nlanguages = ["python"]\n'}
    policy_repo(tmp_path / "repo", wrong, change=good)
    policy_repo(tmp_path / "mixed", wrong, change={**good, "a.py": "def f(a):\n    return a + 1\n"})
    args = ("check", "--ci", "--target", "main", "--root", ".")
    rc, out, err = both(shared_native_cli, tmp_path / "repo", *args)[1]
    assert rc == 0 and "[OWNER REVIEW REQUIRED]" in out, out + err
    assert both(shared_native_cli, tmp_path / "mixed", *args)[1][0] != 0


def test_a_language_without_files_may_be_taken_out_in_both(tmp_path, shared_native_cli):
    good = {".goodfence/config.toml": 'schema = 1\nlanguages = ["python"]\n'}
    policy_repo(tmp_path / "repo", 'schema = 1\nlanguages = ["python", "hlsl"]\n', change=good)
    assert verdicts(shared_native_cli, tmp_path / "repo") == (0, [])


def test_both_forbid_an_include_of_hlsl(tmp_path, shared_native_cli):
    rule = ('[[layers.forbid]]\nid = "r"\nlangs = ["hlsl"]\nfrom = ["ui/**"]\nto = ["db/**"]\nreason = "r"\n')
    policy_repo(tmp_path / "repo", 'schema = 1\nlanguages = ["python", "hlsl"]\n' + rule,
                {"db/s.hlsl": "float s;\n", "ui/a.hlsl": "float a;\n"}, {"ui/a.hlsl": '#include "../db/s.hlsl"\nfloat a;\n'})
    assert verdicts(shared_native_cli, tmp_path / "repo") == (1, ["goodfence-layer-forbidden"])


@pytest.mark.parametrize("extra,reason", [
    pytest.param("", None, id="right"),
    pytest.param("foo = 1\n", "unknown field `foo`", id="unknown-key"),
])
@pytest.mark.parametrize("first", [False, True], ids=["later", "first-policy"])
def test_push_says_what_is_wrong_with_the_policy(tmp_path, shared_native_cli, extra, reason, first):
    """Also for the first policy of a repository, which has nothing to compare with."""
    repo, remote = tmp_path / "repo", tmp_path / "remote"
    remote.mkdir()
    git_run(remote, "init", "-q", "--bare", "-b", "main")
    good = 'schema = 1\nmode = "team"\ntarget = "origin/main"\n'
    policy = {".goodfence/config.toml": good, ".goodfence/baseline.toml": BASELINE}
    git_init_and_commit(repo, {"a.py": "x = 1\n", **({} if first else policy)})
    git_run(repo, "remote", "add", "origin", str(remote))
    git_run(repo, "push", "-q", "origin", "main")
    git_run(repo, "switch", "-c", "topic")
    (repo / "b.py").write_text("y = 1\n")
    if first:
        (repo / ".goodfence").mkdir()
        (repo / ".goodfence/config.toml").write_text(good)
        git_run(repo, "add", "b.py")  # `init` leaves out what Git does not know
        subprocess.run([sys.executable, "-P", "-m", "goodfence", "init", "--root", "."], cwd=repo, check=True, capture_output=True, timeout=30)
    (repo / ".goodfence/config.toml").write_text(good + extra)
    git_commit_all(repo, "change")
    (repo / ".git/goodfence-attached.json").write_text('{"schema": 1, "mode": "team", "target": "origin/main"}\n')
    rc, out, err = both(shared_native_cli, repo, "hook", "pre-push", "--head")[1]
    assert rc == (2 if reason else 0), out + err
    assert not reason or (".goodfence/config.toml: " in err and reason in err and "; " in err), err


@pytest.mark.parametrize("where,wrong,rc", [
    pytest.param("config.toml", "schema = 1\nfoo = 1\n", 2, id="config-key"),
    pytest.param("config.toml", "schema = \n", 2, id="config-syntax"),
    pytest.param("config.toml", "schema = 1\n" + _PY.replace("a.py", "../a"), 2, id="config-selector"),
    pytest.param("baseline.toml", BASELINE.replace("schema = 1", "schema = 2"), 1, id="baseline"),
    pytest.param("variants.toml", "schema = 2\n", 1, id="variants"),
])
@pytest.mark.parametrize("repaired", [False, True])
def test_wrong_policy_in_a_local_check(tmp_path, shared_native_cli, where, wrong, rc, repaired):
    """Without --ci a wrong config.toml is no verdict (exit 2). If only the target is wrong, a repair alone passes.

    Native does not call it a repair to remove an unknown key, because a later release may know it.
    """
    good = "schema = 1\n" if where == "config.toml" else BASELINE if where == "baseline.toml" else 'schema = 1\ndetector = "goodfence/2"\n'
    path = f".goodfence/{where}"
    before, after = (wrong, good) if repaired else (good, wrong)
    policy_repo(tmp_path / "repo", "schema = 1\n", {path: before}, {path: after})
    runs = both(shared_native_cli, tmp_path / "repo", "check", "--target", "main", "--root", ".")
    assert [r[0] for r in runs] == ([0, 2 if "foo = 1" in wrong else 0] if repaired else [rc, rc]), runs


def test_native_refuses_what_it_does_not_carry_out(tmp_path, shared_native_cli):
    """Python carries out an old detector. Native must not pass over it in silence: it stops and names the way out."""
    policy_repo(tmp_path / "repo", "schema = 1\n", {".goodfence/baseline.toml": BASELINE.replace("fence/2", "fence/1")})
    python, native = both(shared_native_cli, tmp_path / "repo", "check", "--ci", "--target", "main", "--root", ".")
    assert python[0] in (0, 1), python
    assert native[0] == 2 and "run `goodfence migrate" in native[1] + native[2], native


_LOCAL = 'schema = 1\nmode = "local"\n'


@pytest.mark.parametrize("before,change,code", [
    pytest.param(_LOCAL, {"b.py": "x = 1\n"}, 0, id="clean"),
    pytest.param(_LOCAL, {"b.py": "import os  # noqa\n"}, 1, id="worse"),
    pytest.param("schema = 1\n", {".goodfence/config.toml": _LOCAL}, 2, id="brought-in"),
])
def test_an_old_private_policy_on_the_target_is_judged_as_before(tmp_path, shared_native_cli, before, change, code):
    """CI goes on with a private policy that the target has, and native says so. A change that brings one in is refused."""
    policy_repo(tmp_path / "repo", before, {}, change)
    python, native = both(shared_native_cli, tmp_path / "repo", "check", "--ci", "--target", "main", "--root", ".")
    assert native[0] == code, native
    if before == _LOCAL:
        assert python[0] == code, python
        assert native[1].count("Old private policy, judged as before.") == 1, native


@pytest.mark.parametrize("rules,table,code", [
    pytest.param(_PY.replace("python", "cpp"), "", 2, id="rule-without-table"),
    pytest.param("", '[layers.cpp]\ninclude_roots = ["."]\n', 2, id="table-without-rule"),
    pytest.param(_PY.replace("python", "cpp"), '[layers.cpp]\nsystem = "unresolved"\n', 1, id="unknown-key"),
    pytest.param(_PY.replace("python", "cpp"), '[layers.cpp]\ninclude_roots = ["."]\n', 0, id="right"),
])
def test_a_cpp_table_has_the_same_exit_code_in_both(tmp_path, shared_native_cli, rules, table, code):
    policy_repo(tmp_path / "repo", 'schema = 1\nlanguages = ["cpp"]\n' + rules + table)
    runs = both(shared_native_cli, tmp_path / "repo", "check", "--ci", "--target", "main", "--root", ".")
    assert [r[0] for r in runs] == [code, code], runs


def test_both_measure_compression(tmp_path, shared_native_cli):
    policy_repo(tmp_path / "repo", 'schema = 1\n[size]\ncompression = "warn"\n', {})
    python, native = both(shared_native_cli, tmp_path / "repo", "check", "--ci", "--target", "main", "--root", ".")
    assert native[0] == python[0] == 0 and "NOT CHECKED" not in native[1], (python, native)


_LOCK = '[[package]]\nname = "a"\nversion = "0.1.0"\n'
_JUNIT = '<testsuite><testcase classname="tests.test_a" name="test_a"/></testsuite>\n'
_TEST = {"tests/test_a.py": "def test_a():\n    assert f(1) == 1\n"}
_NUL = 's = """\n\0\n"""\n# noqa: E501\n'


@pytest.mark.parametrize("config,change,args,rc,rule", [
    pytest.param("[lockfiles.cargo]\nenabled = true\n", {"Cargo.lock": "version = 4\n" + _LOCK}, (), 0, None, id="lock-4"),
    pytest.param("[lockfiles.cargo]\nenabled = true\n", {"Cargo.lock": "version = 2\n" + _LOCK}, (), 1,
                 "goodfence-lockfile-unsupported-version", id="lock-2"),
    pytest.param("", {"j.xml": _JUNIT}, ("--junit", "j.xml"), 0, None, id="junit"),
    pytest.param("", {"j.xml": '<?xml version="1.0" encoding="utf-8"?>\n' + _JUNIT}, ("--junit", "j.xml"), 0, None, id="junit-declaration"),
    pytest.param("", {"j.xml": _JUNIT.replace('" name', '"name')}, ("--junit", "j.xml"), 1, "goodfence-test-unexecuted", id="junit-no-space"),
    pytest.param("", {"j.xml": "<? ?>" + _JUNIT}, ("--junit", "j.xml"), 1, "goodfence-test-unexecuted", id="junit-instruction"),
    pytest.param("", {"b.py": _NUL}, (), 0, None, id="nul-in-python-text"),
    pytest.param("", {"tsconfig.json": '{"compilerOptions": {"strict": true}, "n": 1e400}\n'}, (), 0, None, id="number-beyond-float"),
    pytest.param("", {"package.json": '{"scripts": {"test": "jest"}, "n": -1e400}\n'}, (), 0, None, id="package-number-beyond-float"),
    pytest.param("", {"Game.uproject": "{not json\n"}, (), 0, None, id="unreal-file-without-rules"),
])
def test_odd_file(tmp_path, shared_native_cli, config, change, args, rc, rule):
    before = {"Cargo.lock": change["Cargo.lock"]} if "Cargo.lock" in change else {}
    if "tsconfig.json" in change:  # a new linter config beside code is a finding of its own
        before = {"tsconfig.json": change["tsconfig.json"].replace("1e400", "1")}
    policy_repo(tmp_path / "repo", "schema = 1\n" + config, {**_TEST, **before}, {**change, "a.py": "def f(a):\n    return a + 1\n"})
    runs = both(shared_native_cli, tmp_path / "repo", "check", "--target", "main", "--json", "--root", ".", *args)
    if change.get("b.py") == _NUL and sys.version_info < (3, 12):  # its tokenizer goes on behind the NUL and sees the ignore
        found = [(f["file"], f["line"], f["rule"]) for f in json.loads(runs[0][1])["findings"] if f["severity"] == "HARD FAIL"]
        assert (runs[0][0], found, runs[1][0]) == (1, [("b.py", 4, "goodfence-suppression-grown")], rc), runs
        return
    assert [r[0] for r in runs] == [rc, rc], runs
    if rule:
        assert all(rule in r[1] for r in runs), runs
        if rule.endswith("version"):
            assert all("Cargo 1.83" in r[1] for r in runs), runs


@pytest.mark.parametrize("path,before,after,rule", [
    pytest.param("package.json", '{"scripts": {"test": "jest"}, "n": 1}\n', '{"scripts": {"test": "jest"}, "n": %s}\n', "goodfence-parse-limit", id="package"),
    pytest.param("tsconfig.json", '{"compilerOptions": {"strict": true}, "n": 1}\n', '{"compilerOptions": {"strict": true}, "n": %s}\n',
                 "goodfence-parse-limit", id="tsconfig"),
])
@pytest.mark.parametrize("number,valid", [("01e400", False), ("1.e400", False), ("1e400", True)])
def test_number_beyond_float_must_be_well_formed(tmp_path, shared_native_cli, path, before, after, rule, number, valid):
    policy_repo(tmp_path / "repo", "schema = 1\n", {path: before}, {path: after % number})
    assert verdicts(shared_native_cli, tmp_path / "repo") == ((0, []) if valid else (1, [rule]))


@pytest.mark.parametrize("number", ["1e400", "1e300"])
def test_linter_limit_beyond_float_is_a_change(tmp_path, shared_native_cli, number):
    text = '{"rules": {"max-len": ["error", %s]}}\n'
    policy_repo(tmp_path / "repo", "schema = 1\n", {".eslintrc.json": text % "1.7976931348623157e308"},
                 {".eslintrc.json": text % number, "a.py": "def f(a):\n    return a + 1\n"})
    assert verdicts(shared_native_cli, tmp_path / "repo") == (1, ["goodfence-policy-mixed"])


def test_lockfile_of_version_3(tmp_path, shared_native_cli):
    """Cargo wrote version 3 until 1.82. Native reads it, Python does not."""
    lock = "version = 3\n" + _LOCK
    policy_repo(tmp_path / "repo", "schema = 1\n[lockfiles.cargo]\nenabled = true\n", {"Cargo.lock": lock})
    assert [r[0] for r in both(shared_native_cli, tmp_path / "repo", "check", "--target", "main", "--root", ".")] == [1, 0]
    (tmp_path / "repo/Cargo.lock").write_text(lock.replace("0.1.0", "0.2.0"))
    rc, out, _ = both(shared_native_cli, tmp_path / "repo", "check", "--target", "main", "--root", ".")[1]
    assert rc == 1 and "goodfence-lockfile-version-changed" in out, out


def test_shared_path_modules_are_bounded(tmp_path, shared_native_cli):
    """Each file mounts the next one twice: 2^16 ways to the last file. Both engines must stop early and say why.

    One more level doubles the memory of an engine without the bound; at 16 it stays below 200 MB.
    """
    files = {f"src/m{i}.rs": f'#[path = "m{i + 1}.rs"]\nmod a;\n#[path = "m{i + 1}.rs"]\nmod b;\n' for i in range(16)}
    files |= {"src/lib.rs": "mod m0;\n", "src/m16.rs": "pub fn f() {}\n", "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n'}
    policy_repo(tmp_path / "repo", "schema = 1\n", files)
    runs = both(shared_native_cli, tmp_path / "repo", "check", "--target", "main", "--root", ".")
    assert [r[0] for r in runs] == [2, 2] and all("65536 entries" in r[1] + r[2] for r in runs), runs


def test_nested_brackets_in_swift_take_no_time(tmp_path, shared_native_cli):
    text = "(" * 4000 + ")" * 4000 + '\nfunc testA() throws { throw ((XCTSkip))("a") }\n'
    policy_repo(tmp_path / "repo", 'schema = 1\nlanguages = ["swift"]\n', {"ATests.swift": "func testA() {}\n"}, {"ATests.swift": text})
    runs = both(shared_native_cli, tmp_path / "repo", "check", "--target", "main", "--root", ".")  # stops after 30 s
    assert [r[0] for r in runs] == [1, 1] and all("goodfence-test-skip-added" in r[1] for r in runs), runs


def test_native_names_the_way_out_for_an_option(tmp_path, shared_native_cli):
    policy_repo(tmp_path / "repo", "schema = 1\n")
    _, (rc, _, err) = both(shared_native_cli, tmp_path / "repo", "check", "--target", "main", "--tree", "HEAD")
    assert rc == 2 and "--tree" in err and "see `goodfence --help`" in err, err


def test_both_write_a_sarif_report(tmp_path, shared_native_cli):
    policy_repo(tmp_path / "repo", "schema = 1\n")
    for rc, out, err in both(shared_native_cli, tmp_path / "repo", "check", "--target", "main", "--format", "sarif"):
        assert rc == 0 and json.loads(out)["version"] == "2.1.0", err


def test_native_names_the_setting_for_the_languages(tmp_path, shared_native_cli):
    _, (rc, _, err) = both(shared_native_cli, tmp_path, "check", "--langs", "python")
    assert rc == 2 and "`languages` in .goodfence/config.toml" in err, err


@pytest.mark.parametrize("args", [("--foo",), ("--workers", "x"), ("--workers", "0"), ("--format", "x"), ("--target",), ("--target", "")], ids="_".join)
def test_wrong_option_says_what_to_do(tmp_path, shared_native_cli, args):
    _, (rc, _, err) = both(shared_native_cli, tmp_path, "check", *args)
    assert rc == 2 and f"`{args[0]}`: " in err and "; " in err, err


@pytest.mark.parametrize("command,shows", [
    ((), "goodfence COMMAND --help"), (("check",), "--target"), (("facts",), "--jsonl"),
    (("lease-check",), "--lease"), (("init",), "--apply"),
])
def test_help(tmp_path, shared_native_cli, command, shows):
    runs = both(shared_native_cli, tmp_path, *command, "--help")
    assert [rc for rc, _, _ in runs] == [0, 0], runs
    assert shows in runs[1][1] and all(word in runs[1][1] for word in command)


@pytest.mark.parametrize("args,rc", [
    pytest.param(("--target", "HEAD~1"), 1, id="parent"),
    pytest.param(("--target", "HEAD^"), 1, id="caret"),
    pytest.param(("--target", "HEAD^1~0"), 1, id="chain"),
    pytest.param(("--target", "HEAD"), 0, id="head"),
    pytest.param(("--target", "@"), 0, id="at"),
    pytest.param(("--ci", "--target", "HEAD~1"), 1, id="ci-parent"),
    pytest.param(("--target", "HEAD~9"), 2, id="too-far"),
    pytest.param(("--target", "HEAD^2"), 2, id="no-second-parent"),
    pytest.param(("--target=main",), 1, id="equals-sign"),
    pytest.param(("--base", "main"), 1, id="base"),
])
def test_target_spelling(tmp_path, shared_native_cli, args, rc):
    policy_repo(tmp_path / "repo", "schema = 1\n", {"tests/test_a.py": "def test_a():\n    assert f(1) == 1\n"},
                 {"tests/test_a.py": "import pytest\n@pytest.mark.skip\ndef test_a():\n    assert f(1) == 1\n"})
    runs = both(shared_native_cli, tmp_path / "repo", "check", "--json", "--root", ".", *args)
    assert [r[0] for r in runs] == [rc, rc], runs


@pytest.mark.parametrize("spec,rc", [("@~1", 1), ("@^", 1), ("@^1~0", 1), ("@~0", 0), ("@~9", 2)])
def test_steps_from_the_short_name_of_head(tmp_path, shared_native_cli, spec, rc):
    """Git reads `@` as HEAD, also with steps behind it. The Python CLI does not."""
    policy_repo(tmp_path / "repo", "schema = 1\n", _TEST, _SKIPPED)
    runs = [both(shared_native_cli, tmp_path / "repo", "check", "--json", "--root", ".", *ci, "--target", spec)[1] for ci in ((), ("--ci",))]
    # In CI a target that is the change itself would let everything pass.
    assert [r[0] for r in runs] == [rc, rc or 2], runs


_SKIPPED = {"tests/test_a.py": "import pytest\n@pytest.mark.skip\ndef test_a():\n    assert f(1) == 1\n"}


@pytest.mark.parametrize("kind,ref", [("tag", "refs/tags/origin/v1"), ("branch", "refs/heads/origin/v1")])
@pytest.mark.parametrize("configured", [False, True], ids=["typed", "configured"])
def test_local_name_never_stands_in_for_a_remote_branch(tmp_path, shared_native_cli, kind, ref, configured):
    """Anybody can create a local `origin/v1`. The check does not take it for the remote's branch, but says how to name it."""
    repo = tmp_path / "repo"
    policy_repo(repo, "schema = 1\n" + ('mode = "team"\ntarget = "origin/v1"\n' if configured else ""), _TEST, _SKIPPED)
    git_run(repo, kind, "origin/v1", "topic")
    typed = [()] if configured else [("--target", "origin/v1"), ("--ci", "--target", "origin/v1")]
    for args in typed:
        python, (rc, _, err) = both(shared_native_cli, repo, "check", "--root", ".", *args)
        assert (python[0], rc) == (2, 2)
        assert "the remote `origin` has no branch `v1`" in err and f"write exactly `{ref}`" in err, err
        assert both(shared_native_cli, repo, "check", "--root", ".", "--target", ref)[1][0] == 0
        git_run(repo, "update-ref", "refs/remotes/origin/v1", "main")
        assert both(shared_native_cli, repo, "check", "--root", ".", *args)[1][0] == 1
        git_run(repo, "update-ref", "-d", "refs/remotes/origin/v1")


@pytest.mark.parametrize("name,refs", [
    ("dual", ["refs/heads/dual", "refs/tags/dual"]),
    ("origin/dual", ["refs/heads/origin/dual", "refs/tags/origin/dual"]),
    (None, ["refs/heads/{short}", "{main}"]),
], ids=["branch-and-tag", "with-remote-name", "branch-and-short-id"])
@pytest.mark.parametrize("ci", [(), ("--ci",)], ids=["local", "ci"])
def test_name_that_means_two_things(tmp_path, shared_native_cli, name, refs, ci):
    """Whoever creates a second thing of the same name must not choose the target. The message names both."""
    repo = tmp_path / "repo"
    policy_repo(repo, "schema = 1\n", _TEST, _SKIPPED)
    main = git_run(repo, "rev-parse", "main").stdout.strip()
    refs = [r.format(short=main[:8], main=main) for r in refs]
    name = name or main[:8]
    git_run(repo, "branch", name, "topic")
    if "refs/tags/" in refs[1]:
        git_run(repo, "tag", name, "main")

    def check(target):
        rc, out, err = both(shared_native_cli, repo, "check", "--json", "--root", ".", *ci, "--target", target)[1]
        assert out, err
        return rc, json.loads(out)

    rc, verdict = check(name)
    assert rc == 2 and all(f"`{r}`" in verdict["error"] for r in refs) and "exactly" in verdict["error"], verdict
    assert [check(r)[0] for r in refs] == [0, 1]


@pytest.mark.parametrize("target", ["HEAD", "@", "HEAD~0", "HEAD^0", "HEAD~0~0", "HEAD~00", "HEAD^0^0"])
@pytest.mark.parametrize("origin", [False, True])
def test_target_that_is_the_change_itself(tmp_path, shared_native_cli, target, origin):
    """`target = "HEAD"` compares a commit with itself: every skip would pass, also if the remote's branch is there."""
    repo = tmp_path / "repo"
    policy_repo(repo, f'schema = 1\nmode = "team"\ntarget = "{target}"\n', _TEST, _SKIPPED)
    if origin:
        git_run(repo, "update-ref", ORIGIN_HEAD, "topic")
    python, native = both(shared_native_cli, repo, "check", "--root", ".")
    assert native[0] == 2 and "self-referential team target" in native[2] and "origin/main" in native[2], native
    if target in ("HEAD", "@", "HEAD~0", "HEAD^0") and not origin:
        assert python[0] == 2 and "self-referential" in python[1] + python[2], python


@pytest.mark.parametrize("args", [(), ("--target", "main"), ("--ci", "--target", "main")], ids=["configured", "explicit", "ci"])
def test_target_at_head_says_what_is_not_compared(tmp_path, shared_native_cli, args):
    """On `main` with the target `main` a commit cannot be compared, but a change that is not committed still is."""
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {".goodfence/config.toml": 'schema = 1\nmode = "team"\ntarget = "main"\n', ".goodfence/baseline.toml": BASELINE, **_TEST})

    def native(*more):
        rc, out, err = both(shared_native_cli, repo, "check", *more, "--root", ".", *args)[1]
        return rc, out + err

    rc, text = native()
    assert rc == 0 and text.splitlines()[0] == "[NOT COMPARED] nothing was compared: the target is HEAD itself", text
    (repo / "tests/test_a.py").write_text(_SKIPPED["tests/test_a.py"])
    if "--ci" not in args:
        rc, text = native()
        assert rc == 1 and "goodfence-test-skip-added" in text, text
        assert text.startswith("[NOT COMPARED] commits on this branch are not compared, only changes since the last commit"), text
    git_commit_all(repo, "skip")
    rc, text = native("--json")
    notices = ["[NOT COMPARED] nothing was compared: the target is HEAD itself"]
    assert rc == 0 and json.loads(text)["notices"] == notices, text
    rc, out, err = both(shared_native_cli, repo, "facts", "--jsonl", "--check", "--root", ".", *args)[1]
    header = json.loads(out.splitlines()[0])
    assert (rc, header["exit_code"], header["findings"], header.get("notices")) == (0, 0, [], notices), err
