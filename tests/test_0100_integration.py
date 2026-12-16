"""End-to-end engine policy through the public command dispatcher and real Git objects."""

from dataclasses import replace
import json
import os
import sys

import pytest

from goodfence import cli, policy
from goodfence.baseline import BASELINE_REL, format_baseline_toml
from goodfence.blob_facts import active_blob_cache, blob_cache_scope
from goodfence.cache_ir import decode_record, encode_record
from goodfence.config import CONFIG_REL, GoodfenceConfig, format_config, parse_config
from goodfence.config_values import AUTO_LANGS
from goodfence.engine_config import Csharp, EngineOptions
from goodfence.langs.registry import resolve_langs, scan_files, scan_repository
from goodfence.layer_config import LAYER_RULE_FORBIDDEN, LAYER_RULE_INTEGRITY
from goodfence.model import LayerRule
from goodfence.policy_layers import UNITY_RULES
from tests._kit import git_commit_all, git_init_and_commit, git_run
from tests import test_0100_authority as authority

BASE = format_baseline_toml([], {}, {})
UNITY = EngineOptions(csharp=Csharp(unity=True))
GPU = LayerRule("gpu", ("hlsl",), ("**",), ("private/**",), (), (), True, "Boundary.")
CI = ("check", "--ci", "--target", "main", "--json")
GENERATED = "Assets/Generated.g.cs"


class Cache:
    def __init__(self):
        self.records = {}
        self.hits = []

    def put(self, key, facts):
        self.records[key] = encode_record(key, facts)

    def get(self, key, *, expected_text):
        if key in self.records:
            self.hits.append(expected_text)
            return decode_record(self.records[key], key, expected_text=expected_text)


def invoke(capsys, repo, *args, code=0):
    rc = cli.main([*args, "--root", str(repo)])
    out, err = capsys.readouterr()
    assert rc == code, (rc, out, err)
    return out


def project(repo, files, config):
    tip = git_init_and_commit(repo, {CONFIG_REL: config, BASELINE_REL: BASE, **files})
    git_run(repo, "switch", "-c", "candidate")
    return tip


def shader_policy(*rules, **kwargs):
    return format_config(mode="team", target="main", languages=("hlsl",), layer_rules=rules, **kwargs)


def transition(repo, variant, capsys):
    target = authority.init(repo)
    (repo / authority.MARKER).write_text(authority.EDITOR)
    expected = authority.receipt(target)
    if variant != "missing":
        line = authority.receipt("0" * 40) if variant == "stale" else expected
        (repo / CONFIG_REL).write_text(line + "\n" + authority.config())
    if variant == "mixed":
        (repo / authority.SCRIPT).write_text("using UnityEditor;")
    git_commit_all(repo, "Change compilation role")
    result = json.loads(invoke(capsys, repo, *CI, code=0 if variant == "valid" else 1))
    if variant == "valid":
        assert any("[OWNER REVIEW REQUIRED]" in note and "runtime" in note
                   and authority.MARKER in note for note in result["notices"])
    elif variant == "mixed":
        assert authority.MIXED in {finding["rule"] for finding in result["findings"]}
    else:
        failure, = result["findings"]
        assert failure["rule"] == LAYER_RULE_INTEGRITY and expected in failure["expected"]


def test_transition_receipt_cli(tmp_path, capsys):
    transition(tmp_path / "game", "valid", capsys)


def prospective(repo, capsys, monkeypatch):
    extra = replace(GPU, id="second", to_globs=("other/**",))
    project(repo, {"private/a": "", "other/b": ""}, shader_policy(GPU))
    # Only the protected tip has the new header. Only the candidate has the importer.
    git_run(repo, "switch", "main")
    (repo / "private/tip").write_text("")
    git_commit_all(repo, "Advance target")
    git_run(repo, "switch", "candidate")
    (repo / "main.usf").write_text('#include "private/tip"\n#include "other/b"')
    (repo / CONFIG_REL).write_text(shader_policy(GPU, extra))
    git_commit_all(repo, "Tighten and introduce two edges")
    scans = []
    original = policy.scan_repository

    def observe(*args, **kwargs):
        snapshot = original(*args, **kwargs)
        scans.append((kwargs["tree_oid"], {key.target for key in snapshot.layers.edges}))
        return snapshot

    monkeypatch.setattr(policy, "scan_repository", observe)
    result = json.loads(invoke(capsys, repo, *CI, code=1))
    assert len(scans) == 2 and scans[0][0] == scans[1][0] and scans[0][0]
    assert [s[1] for s in scans] == [{"private/tip", "other/b"}, {"private/tip"}]
    assert {f["rule"] for f in result["findings"]} == {LAYER_RULE_FORBIDDEN}
    assert {f["line"] for f in result["findings"]} == {1, 2}


@pytest.mark.parametrize("depth,code", [(512, 0), (513, 2)])
def test_csharp_conditional_cap_cli(tmp_path, capsys, depth, code):
    repo = tmp_path / "game"
    project(repo, {"Assets/Run.cs": ""}, authority.config())
    src = "#if FEATURE\n" * depth + "class C {}\n" + "#endif\n" * depth
    (repo / "Assets/Run.cs").write_text(src)
    git_commit_all(repo, "Nest C# conditionals")
    result = invoke(capsys, repo, *CI, code=code)
    assert ("cs-conditional-cap" in result) == (depth > 512)


def test_unity_import_and_excluded_dependency(tmp_path, capsys, monkeypatch):
    repo = tmp_path / "unity"
    git_init_and_commit(repo, {
        CONFIG_REL: 'mode="team"\nlanguages=["csharp"]\ntarget="main"\n',
        BASELINE_REL: BASE, "Assets/Game.asmdef": '{"name":"Game"}',
    })
    # Exercise the actual interactive stdin check with a pseudo-terminal.
    master, slave = os.openpty()
    try:
        with os.fdopen(slave) as tty, monkeypatch.context() as local:
            local.setattr(sys, "stdin", tty)
            proposed = invoke(capsys, repo, "unity-import")
            assert parse_config(proposed)[0].layer_rules == UNITY_RULES
            invoke(capsys, repo, "unity-import", "--write")
            installed = (repo / CONFIG_REL).read_bytes()
            invoke(capsys, repo, "unity-import", "--write")
            assert (repo / CONFIG_REL).read_bytes() == installed
    finally:
        os.close(master)
    git_commit_all(repo, "Enable reviewed Unity policy")
    git_run(repo, "switch", "-c", "candidate")
    invoke(capsys, repo, "unity-import", "--verify")
    (repo / GENERATED).write_text("using UnityEditor;")
    git_commit_all(repo, "Add excluded generated script")
    invoke(capsys, repo, "unity-import", "--verify")
    report = json.loads(invoke(capsys, repo, "report", "--json"))
    assert report["total_files"] == 0
    edges = [edge["key"] for rule in report["layers"]["rules"] for edge in rule["edges"]]
    assert edges == [["unity-runtime-no-editor-sdk", "csharp", GENERATED, "external", "ns:UnityEditor"]]
    for args in (CI, ("check", "--target", "main", "--json")):
        finding, = json.loads(invoke(capsys, repo, *args, code=1))["findings"]
        assert finding["file"] == GENERATED and finding["rule"] == LAYER_RULE_FORBIDDEN
    (repo / CONFIG_REL).write_bytes(installed + b"# drift\n")
    invoke(capsys, repo, "unity-import", "--verify", code=1)


@pytest.mark.parametrize("opts", [["--wri"], ["--write", "--verify"], ["--root"], ["--secret=private"]])
def test_sanitized_import_errors(opts, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["unity-import", *opts])
    err = capsys.readouterr().err
    assert exc.value.code == 2 and "unity-import" in err and "private" not in err


def test_import_veto(tmp_path, monkeypatch, capsys):
    from goodfence import unity_import

    def observe(args):
        assert active_blob_cache() is None
        return 0

    monkeypatch.setattr(unity_import, "run_unity_import", observe)
    with blob_cache_scope(object()) as outer:
        invoke(capsys, tmp_path, "unity-import")
        assert active_blob_cache() is outer


def test_cache_cli_and_snapshot_parity(tmp_path, monkeypatch, capsys):
    from goodfence.cache_store import BlobCacheStore

    repo = tmp_path / "repo"
    rules = (*UNITY_RULES, GPU)
    cfg = format_config(mode="team", target="main", languages=("csharp", "hlsl"),
                        engine=UNITY, layer_rules=rules)
    project(repo, {"Assets/Game.asmdef": '{"name":"Game"}', "private/a": ""}, cfg)
    files = {
        "main.HLSL": '\ufeff// α\r\n#include "vendor/bridge"\rvoid run() {}',
        "vendor/bridge": '#include "../private/a"',
        GENERATED: "\ufeff// Å\r\nusing UnityEditor;",
        "Assets/X.cs": "class X {}",
    }
    for path, src in files.items():
        (repo / path).parent.mkdir(exist_ok=True)
        (repo / path).write_bytes(src.encode())
    head = git_commit_all(repo, "Add dependencies")
    parsed, error = parse_config(cfg)
    assert not error
    work = scan_repository(repo, config=parsed)
    assert work == scan_repository(repo, config=parsed, tree_oid=head)
    assert work == scan_files({**files, "Assets/Game.asmdef": '{"name":"Game"}', "private/a": ""}, config=parsed)
    assert work.files_by_lang["hlsl"]["main.HLSL"].startswith("// α\n#include")
    assert work.graphs["hlsl:workspace"].nodes == ("main.HLSL", "private/a", "vendor/bridge")
    assert set(work.file_line_counts) == {"main.HLSL", "Assets/X.cs"}
    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    calls = []
    get = BlobCacheStore.get

    def observe(*args, **kwargs):
        result = get(*args, **kwargs)
        calls.append(result is not None)
        return result

    monkeypatch.setattr(BlobCacheStore, "get", observe)
    for command, code in [(("report", "--json"), 0), (("check", "--json", "--target", "main"), 1)]:
        calls.clear()
        first = invoke(capsys, repo, *command, code=code)
        if code == 0:
            assert calls and not any(calls)
        calls.clear()
        assert invoke(capsys, repo, *command, code=code) == first
        assert len(calls) >= 5 and all(calls)
        calls.clear()
        assert invoke(capsys, repo, *command, "--no-cache", code=code) == first
        assert not calls
    invoke(capsys, repo, *CI, code=1)
    assert not calls


def test_shaderlab_and_baseline_lifecycle(tmp_path, capsys):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {
        CONFIG_REL: shader_policy(GPU), "Assets/Example.SHADER": "ShaderLab",
        "a.hlsl": '#include "private/x"', "private/x": "",
    })
    report = json.loads(invoke(capsys, repo, "report", "--json"))
    rule, = report["layers"]["rules"]
    assert rule["uncovered_files"] == ["Assets/Example.SHADER"] and len(rule["edges"]) == 1
    invoke(capsys, repo, "init", "--langs", "python", code=2)
    assert not (repo / BASELINE_REL).exists()
    invoke(capsys, repo, "init")
    assert "private/x" in (repo / BASELINE_REL).read_text()
    git_commit_all(repo, "Baseline")
    git_run(repo, "switch", "-c", "cleanup")
    (repo / "a.hlsl").write_text("")
    invoke(capsys, repo, "accept", "--target", "main")
    assert "private/x" not in (repo / BASELINE_REL).read_text()
    git_commit_all(repo, "Retire edge")
    impact = json.loads(invoke(capsys, repo, "impact", "--git-only", "--json"))
    assert impact["measured"]["git"]["forbidden_rows"] == 1


@pytest.mark.parametrize("lang", ["wgsl", "hlsl", "gdshader"])
def test_shader_compression_cli(tmp_path, capsys, lang):
    repo = tmp_path / lang
    project(repo, {}, format_config(mode="team", languages=(lang,), compression="warn"))
    (repo / f"packed.{lang}").write_text("x = x + 1;" * 100)
    git_commit_all(repo, "Packed shader")
    report = json.loads(invoke(capsys, repo, *CI))
    warning, = report["findings"]
    assert report["ok"] and warning["rule"] == "goodfence-file-compression"
    assert "dense" in warning["actual"]


@pytest.mark.parametrize("auto", ["auto", "", ()])
def test_auto_coverage(auto):
    files = {f"a.{ext}": "" for ext in ("py", "cs", "cpp", "rs", "js", "swift", "wgsl", "usf", "gdshader")}
    assert resolve_langs(auto) == list(AUTO_LANGS) and len(AUTO_LANGS) == 6
    legacy = scan_files(files, list(AUTO_LANGS))
    assert scan_files(files, config=GoodfenceConfig(languages=auto)) == legacy
    assert set(legacy.files_by_lang) == set(AUTO_LANGS)
    assert "unsupported or disabled" in parse_config(format_config(languages=auto, layer_rules=(GPU,)))[1]


@pytest.mark.parametrize("text", [b"\xff", b"x\0", b"/* unclosed"])
def test_invalid_required_source(tmp_path, capsys, text):
    repo = tmp_path / "repo"
    cfg = format_config(mode="team", languages="wgsl", layer_rules=(replace(GPU, langs=("wgsl",)),))
    project(repo, {}, cfg)
    (repo / "bad.wgsl").write_bytes(text)
    git_commit_all(repo, "Bad shader")
    report = json.loads(invoke(capsys, repo, "report", "--json", code=1))
    assert report["layers"]["status"] == "invalid"
    invoke(capsys, repo, "report", "--layer-baseline", code=1)
    assert LAYER_RULE_INTEGRITY in invoke(capsys, repo, *CI, code=1)
    with pytest.raises(ValueError):
        scan_repository(repo, ["wgsl"])


def test_git_closure_without_rules(tmp_path, capsys):
    repo = tmp_path / "repo"
    project(repo, {"main.hlsl": '#include "vendor/bridge"', "vendor/bridge": ""}, shader_policy())
    (repo / "vendor/bridge").write_bytes(b"\xff")
    git_commit_all(repo, "Malformed excluded input")
    (repo / "vendor/bridge").write_bytes(b"")
    assert "invalid-utf8" in invoke(capsys, repo, *CI, code=2)
    assert not scan_repository(repo, ["hlsl"]).layers


def test_migration_and_export_require_complete_coverage(tmp_path, capsys):
    repo = tmp_path / "partial"
    project(repo, {"main.compute": ""}, shader_policy(GPU))
    before = (repo / BASELINE_REL).read_bytes()
    for args in (("migrate",), ("accept",), ("report", "--layer-baseline")):
        invoke(capsys, repo, *args, "--langs", "python", code=2)
        assert (repo / BASELINE_REL).read_bytes() == before
    partial = json.loads(invoke(capsys, repo, "report", "--json", "--langs", "python"))
    assert partial["layers"]["omitted_rules"] == ["gpu"]


def test_replay_rebinds_mount_and_unity_roles():
    from goodfence.engine_config import Hlsl, Mount

    files = {
        "entry.usf": '#include "/Project/entry.inc"',
        "private/entry.inc": "", "shared/entry.inc": "",
        "Assets/Game.asmdef": '{"name":"Game"}', GENERATED: "using UnityEditor;",
    }
    with blob_cache_scope(Cache()) as cache:
        for folder, descriptor in (("private", authority.RUNTIME), ("shared", authority.EDITOR)):
            files["Assets/Game.asmdef"] = descriptor
            options = replace(UNITY, hlsl=Hlsl(mount=(Mount("/Project", folder),)))
            cfg = GoodfenceConfig(languages="hlsl,csharp", engine=options, layer_rules=(GPU, *UNITY_RULES))
            snap = scan_files(files, config=cfg)
            assert snap.graphs["hlsl:workspace"].edges["entry.usf"] == (folder + "/entry.inc",)
            assert len(snap.layers.edges) == (2 if folder == "private" else 0)
        assert files[GENERATED] in cache.hits and files["entry.usf"] in cache.hits


def test_oversize_cache_fallback_preserves_every_site(monkeypatch):
    from goodfence.langs import _engine_scan

    extracted = []
    original = _engine_scan.csharp_facts

    def trace(src):
        extracted.append(src)
        return original(src)

    monkeypatch.setattr(_engine_scan, "csharp_facts", trace)

    text = "namespace Game;\n" + "global::Game.Rendering.Feature.Run();\n" * 3000
    cfg = GoodfenceConfig(languages="csharp", layer_rules=(replace(GPU, langs=("csharp",)),))
    files = {"run.cs": text, "private/lib.cs": "namespace Game.Rendering; class Feature {}"}
    with blob_cache_scope(Cache()) as cache:
        first = scan_files(files, config=cfg)
        assert scan_files(files, config=cfg) == first
        assert extracted.count(text) == 2 and extracted.count(files["private/lib.cs"]) == 1
    edge, = first.layers.edge_records.values()
    assert len(edge.sites) == 3000 and edge.sites[-1].line == 3001


def test_godot_escape_has_unresolved_site_and_integrity_failure():
    from goodfence.engine_config import Gdshader

    rule = replace(GPU, langs=("gdshader",))
    cfg = GoodfenceConfig(languages="gdshader", engine=EngineOptions(gdshader=Gdshader("game")), layer_rules=(rule,))
    snap = scan_files({"game/a.gdshader": '#include "../private/file"', "private/file": ""}, config=cfg)
    assert snap.layers.status == "invalid"
    assert {e.cause for e in snap.layers.input_errors} == {"unsafe-path"}
    assert {k.kind for k in snap.layers.edges} == {"unresolved"}
    graph = snap.graphs["gdshader:workspace"]
    assert graph.unresolved_edges == 1 and graph.nodes == ("game/a.gdshader",)
