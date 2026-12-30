"""Local persistence, authority vetoes and whole-command replay differentials."""

from dataclasses import replace
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys

import pytest

from goodfence import cache_ir, cli
from goodfence.agent.hook import run_hook_stop
from goodfence.baseline import format_empty_variants_toml
from goodfence.blob_facts import active_blob_cache, blob_cache_scope
from goodfence.cache_store import BlobCacheStore
from goodfence.clones import detect_clones
from goodfence.config import CppLayerConfig, format_config, load_config
from goodfence.cycles import compute_all_cycles
from goodfence.git_io import compute_prospective_merge_tree
from goodfence.langs.registry import scan_files, scan_repository
from goodfence.model import LayerRule, RustTokenFact
from tests._kit import git_commit_all, git_init_and_commit, git_run
from tests.test_cache_roundtrip import EMPTY, KEY


RULE = LayerRule("ui", ("cpp",), ("ui/**",), ("store/**",), (), (), True, "Use the adapter.")
CONFIG = format_config(target="main", mode="team", layer_rules=(RULE,), cpp=CppLayerConfig((".",)))
BODY = "def compute(x):\n" + "    x = (x.convert(1, 2) + x)\n" * 28
VIEW = '#include "store/db.h"\n#define LIMIT 4\nint count(int x) { return x + LIMIT; } // NOLINT\n'
FILES = {
    "pkg/a.py": "from . import b\n" + BODY,
    "pkg/b.py": "from . import a\n" + BODY,
    "pkg/__init__.py": "",
    "pkg/broken.py": "def bad(:\n",
    "web/ui.ts": 'import {x} from "./api"; export function f() { return x; }\n',
    "web/api.js": 'export const x = require("./ui");\n',
    "Cargo.toml": '[package]\nname="app"\nversion="1.0.0"\n',
    "src/lib.rs": "mod dep; use crate::dep::foo; #[cfg(test)] mod tests { fn t() {} }\n",
    "src/dep.rs": "pub fn foo() { let café = 4; }\n",
    "ui/view.cpp": "int count(int x) { return x; }\n",
    "ui/view.c": '#include "view.h"\n',
    "ui/view.h": "#pragma once\n",
    "store/db.h": "int fetch(void);\n",
    "src/App.cs": "using System; namespace Project { class App { int F() { return 3; } } }\n",
    "ios/App.swift": "import UIKit\nfunc show() { print(1) }\n",
    "android/App.kt": "package app\nimport app.model.View\nfun show() { println(1) }\n",
}
CHECK = ("check", "--target", "main", "--as-of", "2026-12-11")
REPORT = ("report",)
OUTPUTS = (CHECK, (*CHECK, "--json"), (*CHECK, "--format", "sarif"),
           REPORT, (*REPORT, "--json"), (*REPORT, "--layer-baseline"))


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    monkeypatch.delenv("GOODFENCE_STATE_DIR")
    monkeypatch.setenv("GOODFENCE_NO_LOCAL_METRICS", "1")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    return tmp_path / "state/goodfence/cache/blobs"


def project(tmp_path, detector="goodfence/2"):
    repo = tmp_path / "project"
    git_init_and_commit(repo, {**FILES, ".goodfence/config.toml": CONFIG,
                               ".goodfence/variants.toml": format_empty_variants_toml(detector)})
    assert cli.main(["init", "--root", str(repo)]) == 0
    assert detector in (repo / ".goodfence/baseline.toml").read_text()
    git_commit_all(repo, "protect policy")
    git_run(repo, "switch", "-c", "pr")
    (repo / "ui/view.cpp").write_text(VIEW)
    git_commit_all(repo, "add forbidden include")
    return repo


def invoke(repo, args, capsys, output=None):
    capsys.readouterr()
    argv = [*args, "--root", str(repo)]
    if output:
        output.unlink(missing_ok=True)
        argv.extend(("--output", str(output)))
    rc = cli.main(argv)
    streams = capsys.readouterr()
    return rc, streams.out, streams.err, output.read_bytes() if output else None


def records(state):
    return {path: (path.stat().st_ino, path.stat().st_mtime_ns, path.read_bytes())
            for path in state.glob("*/*")}


@pytest.mark.parametrize("detector", ("goodfence/1", "goodfence/2"))
def test_output_matrix(tmp_path, state, detector, capsys, monkeypatch):
    repo = project(tmp_path, detector)
    assert not state.exists()
    calls = []
    read = BlobCacheStore.get

    def observe(store, key, **kwargs):
        facts = read(store, key, **kwargs)
        calls.append((kwargs["expected_text"], facts))
        return facts

    monkeypatch.setattr(BlobCacheStore, "get", observe)
    for args in OUTPUTS:
        cold = invoke(repo, (*args, "--no-cache"), capsys)
        assert cold[0] == int(args[0] == "check") and cold[1] and not cold[2]
        assert not calls
        if "--layer-baseline" in args:
            assert "store/db.h" in cold[1]
        assert invoke(repo, args, capsys) == cold
        primed = records(state)
        assert primed and any(facts is None for _, facts in calls)
        calls.clear()
        assert invoke(repo, args, capsys) == cold
        assert records(state) == primed and calls and all(facts for _, facts in calls)
        view = next(facts for text, facts in calls if text == VIEW)
        assert view.functions and view.suppressions and view.graph_ops and view.layer_ops and view.macro_count
        calls.clear()
        for path in list(primed)[::2]:
            path.unlink()
        assert invoke(repo, args, capsys) == cold
        assert {facts is None for _, facts in calls} == {True, False}
        for path in primed:
            path.write_bytes(b"damaged")
        assert invoke(repo, args, capsys) == cold
        assert {k: v[2] for k, v in records(state).items()} == {k: v[2] for k, v in primed.items()}
        if args[0] == "check":
            output = tmp_path / "result"
            written = invoke(repo, args, capsys, output)
            assert written[3] and written == invoke(repo, (*args, "--no-cache"), capsys, output)
        shutil.rmtree(state)
        calls.clear()
    assert active_blob_cache() is None


def test_stop_hook_runs_local_checker(tmp_path, state):
    repo = project(tmp_path)
    assert not state.exists()
    assert run_hook_stop(repo=repo, payload={"session_id": "a"}) == 2
    primed = records(state)
    assert primed
    assert run_hook_stop(repo=repo, payload={"session_id": "b"}) == 2
    assert records(state) == primed


def deny_storage(monkeypatch):
    for name in ("goodfence.cache_store", "goodfence.cache_ir"):
        monkeypatch.setitem(sys.modules, name, None)

    def fail(*args, **kwargs):
        pytest.fail("vetoed command attempted to open persistent state")

    monkeypatch.setattr(BlobCacheStore, "__init__", fail)


@pytest.mark.parametrize("veto", ("flag", "environment", "CI0", "CI1", "missing", "relative"))
def test_veto_before_import(tmp_path, state, veto, capsys, monkeypatch):
    repo = project(tmp_path)
    # init uses the policy writer's own lock directory. Give the readers fresh state.
    state = tmp_path / "fresh/goodfence/cache/blobs"
    monkeypatch.setenv("XDG_STATE_HOME", str(state.parents[2]))
    expected = [invoke(repo, (*args, "--no-cache"), capsys) for args in OUTPUTS]
    deny_storage(monkeypatch)
    if veto == "environment":
        monkeypatch.setenv("GOODFENCE_NO_CACHE", "1")
    elif veto.startswith("CI"):
        monkeypatch.setenv("CI", veto[-1])
    elif veto in ("missing", "relative"):
        for var in ("HOME", "XDG_STATE_HOME"):
            if veto == "missing":
                monkeypatch.delenv(var)
            else:
                monkeypatch.setenv(var, "relative")
        monkeypatch.setenv("GOODFENCE_STATE_DIR", str(state.parents[1]))
    for args, cold in zip(OUTPUTS, expected):
        assert invoke(repo, (*args, "--no-cache") if veto == "flag" else args, capsys) == cold
    assert not state.parents[2].exists()


def test_ci_ignores_valid_and_forged_records_and_policy_changes(tmp_path, state, capsys, monkeypatch):
    repo = project(tmp_path)
    args = (*CHECK, "--json", "--ci")
    cold = invoke(repo, args, capsys)
    assert cold[0] == 1 and "store/db.h" in cold[1] and not state.exists()
    assert invoke(repo, CHECK, capsys)[0] == 1
    valid = records(state)
    assert valid
    with monkeypatch.context() as patch:
        deny_storage(patch)
        assert invoke(repo, args, capsys) == cold
    assert records(state) == valid
    for path, (_, _, record) in valid.items():
        key = bytes.fromhex(path.name)
        facts = cache_ir.decode_record(record, key)
        if facts.layer_ops:
            path.write_bytes(cache_ir.encode_record(key, replace(facts, layer_ops=(), suppressions=())))
    poisoned = records(state)
    assert poisoned != valid
    assert invoke(repo, CHECK, capsys)[0] == 0  # Deliberately forged local hit really changes the result.
    deny_storage(monkeypatch)
    assert invoke(repo, args, capsys) == cold
    (repo / ".goodfence/config.toml").write_text(format_config(mode="team", target="main"))
    git_commit_all(repo, "mix policy loosening with source edit")
    rc, out, _, _ = invoke(repo, args, capsys)
    assert rc == 1 and "goodfence-policy-mixed" in out
    assert records(state) == poisoned


def test_unsafe_cache_and_home_fallback(tmp_path, state, capsys, monkeypatch):
    repo = project(tmp_path)
    cold = invoke(repo, (*CHECK, "--no-cache"), capsys)
    private = state.parents[1]
    private.chmod(0o777)
    assert invoke(repo, CHECK, capsys) == cold and not state.exists()
    monkeypatch.setenv("XDG_STATE_HOME", "relative")
    assert invoke(repo, CHECK, capsys) == cold
    assert records(Path(os.environ["HOME"]) / ".local/state/goodfence/cache/blobs")


def test_policy_writers_and_unrelated_commands_stay_cold(tmp_path, state, monkeypatch):
    deny_storage(monkeypatch)
    repo = tmp_path / "writers"
    git_init_and_commit(repo, {"a.py": BODY, ".goodfence/config.toml": format_config(mode="team", target="main")})
    for command in ("init", "accept", "migrate"):
        assert cli.main([command, "--root", str(repo)]) == 0
    assert cli.main(["doctor", "--install"]) == 0
    for command in ("init", "accept", "migrate", "doctor", "review", "attach"):
        with pytest.raises(SystemExit) as error:
            cli.build_parser().parse_args([command, "--no-cache"])
        assert error.value.code == 2
    assert not state.exists()


def detail(snapshot, detector):
    clones = detect_clones(snapshot.functions, detector=detector)
    assert clones and all(c.site for c in clones)
    return snapshot, compute_all_cycles(snapshot.graphs), [(c, c.site) for c in clones]


@pytest.mark.parametrize("detector", ("goodfence/1", "goodfence/2"))
def test_snapshot_order_and_tree_replay(tmp_path, state, detector):
    repo = project(tmp_path, detector)
    cfg, error = load_config(repo)
    assert not error
    base = git_run(repo, "rev-parse", "main").stdout.strip()
    tree, error = compute_prospective_merge_tree(repo, base)
    assert tree and not error
    with BlobCacheStore(repo) as store:
        for oid in (None, base, tree):
            def scan():
                return detail(scan_repository(repo, config=cfg, tree_oid=oid), detector)

            cold = scan()
            with blob_cache_scope(store):
                assert scan() == scan() == cold
            assert cold[0].layers.status == "complete"
            assert bool(cold[0].layers.edges) == (oid != base)
        for mode in ("disabled", "complete", "partial", "invalid"):
            active = None if mode == "disabled" else cfg
            langs = ["python"] if mode == "partial" else None
            files = {**FILES, "ui/view.cpp": '#include "no end' if mode == "invalid" else VIEW}
            blobs = {k: (v.encode(), "utf8-lf") for k, v in files.items()}
            items = sorted(files.items())
            cold = detail(scan_files(dict(items), langs, config=active), detector)
            if active:
                assert cold[0].layers.status == mode
            with blob_cache_scope(store):
                for order in (items, items[::-1], random.Random(42).sample(items, len(items))):
                    assert detail(scan_files(dict(order), langs, config=active, raw_blobs=blobs), detector) == cold


def test_hash_seed_and_no_home_subprocess(tmp_path, state):
    repo = project(tmp_path)
    program = """
import sys
from goodfence.cli import main
for args in %r:
    rc = main(args)
    assert rc == int(args[0] == 'check')
if 'HOME' not in __import__('os').environ:
    assert 'goodfence.cache_store' not in sys.modules and 'goodfence.cache_ir' not in sys.modules
""" % (OUTPUTS,)
    def run(seed, no_home=False):
        env = dict(os.environ, PYTHONHASHSEED=seed, LC_ALL="C", TZ="UTC")
        if no_home:
            env.pop("HOME")
            env.pop("XDG_STATE_HOME")
        proc = subprocess.run([sys.executable, "-P", "-c", program], cwd=repo, env=env, capture_output=True)
        assert proc.returncode == 0, proc.stderr
        return proc.stdout, proc.stderr

    cold = run("0", no_home=True)
    assert not state.exists()
    for seed in ("0", "1", "42", "237", "999", "random"):
        assert run(seed) == cold and records(state)


@pytest.mark.parametrize("text", ("a\nb", "a\rb", "a\r\nb", "é\nb"))
def test_rust_validation_preserves_raw_line_bound(text):
    def record(line):
        token = RustTokenFact("IDENT", "b", line, len(text) - 1)
        return cache_ir.encode_record(KEY, replace(EMPTY, rust_tokens=(token,)))

    valid = text.count("\n") + 1
    cache_ir.decode_record(record(valid), KEY, expected_text=text)
    with pytest.raises(ValueError):
        cache_ir.decode_record(record(valid + 1), KEY, expected_text=text)
    with pytest.raises(ValueError):
        cache_ir.decode_record(record(valid), KEY, expected_text=text[:-1] + "c")


def test_large_multi_crate_graph_and_unguarded_parent(tmp_path, state):
    rules = (LayerRule("rs", ("rust",), ("b/**",), ("a/**",), (), (), True, "One way."),)
    repo = tmp_path / "crates"
    git_init_and_commit(repo, {
        ".goodfence/config.toml": format_config(layer_rules=rules),
        "a/Cargo.toml": '[package]\nname="a"\nversion="1.0.0"\n',
        "a/src/lib.rs": 'mod nested { pub mod leaf; }\n//' + " " * (8 << 20),
        "a/src/nested/leaf.rs": 'use crate::nested;\n',
        "b/Cargo.toml": '[package]\nname="b"\nversion="1.0.0"\n[dependencies]\na={path="../a"}\n',
        "b/src/lib.rs": "mod child; use crate::child::f;\n",
        "b/src/child.rs": "pub fn f() { let x = 1; }\n",
    })
    cfg, error = load_config(repo)
    assert not error
    cold = scan_repository(repo, config=cfg)
    assert cold.layers.edges and len(cold.graphs) == 2
    with BlobCacheStore(repo) as store, blob_cache_scope(store):
        assert scan_repository(repo, config=cfg) == cold
        assert scan_repository(repo, config=cfg) == cold
    assert len(records(state)) == 4


def test_glob_optimization_preserves_segment_semantics():
    from goodfence.config import _match_glob_pattern, matches_any_glob

    patterns = ("**/*.pb.h", "a/*/b/**", "src/**", "**/build/generated/**", "*.js", "./a.b", "a+b")
    for path in ("", "/", "x.js", "x/y.js", "x.pb.h", "a//b/c", "a/b/b/", "a/b/b/c", "a+b",
                 "build/generated/z", "src", "./src/", "src//z", "src/a\nb", "./a.b", "src/é"):
        for group in (patterns, *((p,) for p in patterns), ("[ab]",), ("**",), ("a/**/b",)):
            assert matches_any_glob(path, group) == any(_match_glob_pattern(path, p) for p in group)
