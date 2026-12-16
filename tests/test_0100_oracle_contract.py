"""Development oracle crossing contract. No compilers or external checkouts required."""

from hashlib import sha256
import json
from pathlib import Path

import pytest

if not (Path(__file__).resolve().parents[1] / "tools" / "goodfence_oracle").is_dir():
    pytest.skip("development oracle tools are excluded from sdist (reproducer: OPUS-SC-1)", allow_module_level=True)

from tools.goodfence_oracle import engine, engine_trace as trace


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def test_oracle_schema():
    manifest = engine.load_manifest()
    assert manifest["schema"] == "goodfence-engine-oracle/1"
    ref = manifest["reference"]
    assert ref["corpus_sha256"] == "2e6bf1acdd063753a876b49cdb7cf6901aacb3409d8581efdc5e211377e9034d"
    assert ref["fn_digest"] == "e7527d36f09714833413f7dda8c1aec8968696b74463fd989813bac9ed0938fb"
    assert ref["fam_digest"] == "7063935bb0a28292e4de85c85b615c0dc1c5c8e8208cfae06cfbfacd4b150b6c"
    assert [ref[k] for k in ("files", "loc", "functions", "entries")] == [12, 9098, 203, 30]
    rows = engine.observations(manifest)
    assert {r["language"] for r in rows} == {"wgsl", "hlsl", "gdshader", "csharp"}
    keys = ("language", "variant", "file", "line", "form", "target")
    assert rows == sorted(rows, key=lambda row: tuple(row[k] for k in keys))
    assert trace.serialize_observations(reversed(rows)) == json.dumps(rows, sort_keys=True, separators=(",", ":"))
    assert digest(rows) == manifest["observations_sha256"]
    for case in manifest["fixtures"]:
        assert case["license"] == "Apache-2.0"
        assert digest({k: v for k, v in case.items() if k != "sha256"}) == case["sha256"]


# Recorded stdout and stderr from Ubuntu Clang 21.1.8, -DFEATURE=1 -Iinc main.hlsl.
MARKERS = """# 1 "main.hlsl"
# 1 "<built-in>" 1
# 1 "<built-in>" 3
# 479 "<built-in>" 3
# 1 "<command line>" 1
# 1 "<built-in>" 2
# 1 "main.hlsl" 2

# 1 "./on.hlsli" 1
# 1 "inc/leaf.h" 1
float leaf;
# 2 "./on.hlsli" 2
# 3 "main.hlsl" 2




# 1 "./shared.inc" 1
float shared;
# 8 "main.hlsl" 2

"""
INCLUDES = ". ./on.hlsli\n.. inc/leaf.h\n. ./shared.inc\n"


def test_clang_trace():
    case = next(c for c in engine.load_manifest()["fixtures"] if c["id"] == "clang")
    rows = trace.parse_clang_trace(MARKERS, INCLUDES, "FEATURE=1", files=case["files"])
    assert [(r["file"], r["line"], r["target"]) for r in rows] == [
        ("main.hlsl", 2, "on.hlsli"),
        ("main.hlsl", 6, "shared.inc"),
        ("on.hlsli", 1, "inc/leaf.h"),
    ]
    assert rows == [r for r in engine.observations(engine.load_manifest()) if r["variant"] == "FEATURE=1"]


@pytest.mark.parametrize("stderr", ["", INCLUDES.replace(".. ", ". "), INCLUDES.replace("on.", "off.")])
def test_inconsistent_trace_rejected(stderr):
    with pytest.raises(ValueError):
        trace.parse_clang_trace(MARKERS, stderr, "FEATURE=1")


def test_compare():
    owner = dict(language="wgsl", variant="oil", file="a.wgsl", line=1, form="wesl-use",
                 target="b.wgsl", kind="path")
    extra = dict(owner, target="alt.wgsl")
    debt = dict(owner, kind="unresolved", target="pkg::mod::item")
    assert engine.compare([owner], [owner])["status"] == "ok"
    assert engine.compare([owner], [])["missing_observed"] == [owner]
    assert engine.compare([owner], [extra, owner])["status"] == "failed"
    allowed = [dict(extra, reason="conditional-arm")]
    classified = engine.compare([owner], [extra, owner], allowed)
    assert classified["status"] == "ok" and classified["conservative_extras"] == allowed
    unsafe = engine.compare([owner, debt], [owner])
    assert unsafe["status"] == "failed" and unsafe["false_certainty"]
    assert engine.compare([owner, debt], [debt, owner])["status"] == "ok"


def test_synthetic_corpus(tmp_path):
    a = b"/* /* fn nope() {} */ @compute */\r\nfn z() {}\nfn a() {}"
    b = b"// @compute\n@compute @workgroup_size(1)\nfn main() {}\n"
    (tmp_path / "b.wgsl").write_bytes(b)
    (tmp_path / "a.wgsl").write_bytes(a)
    rows = [("a.wgsl::z", 2), ("a.wgsl::a", 3), ("b.wgsl::main", 3)]
    families = [("cf-z", 501, ["a.wgsl::a", "a.wgsl::z"]), ("cf-a", 200, ["b.wgsl::main"])]
    result = trace.wgsl_corpus(tmp_path, provider=lambda sources: (rows, families))
    assert result["corpus_sha256"] == sha256(b"a.wgsl\0" + a + b"b.wgsl\0" + b).hexdigest()
    assert [result[k] for k in ("files", "loc", "functions", "entries")] == [2, 6, 3, 1]
    assert result["fn_digest"] == result["lexical_digest"] == digest(rows)
    assert result["fam_digest"] == digest(families)


def fixture(name):
    return next(c for c in engine.load_manifest()["fixtures"] if c["id"] == name)


def test_frozen_provenance_and_options():
    from goodfence.engine_config import parse_engine

    manifest = engine.load_manifest()
    assert digest(manifest) == "5bc193427761bf5d7a46727cee1578d626e7a0baa34183f7cf330638fc9e941f"
    assert manifest["tools"]["wesl"]["version"] == "0.5.0"
    for case in manifest["fixtures"]:
        options, rest = parse_engine({case["language"]: case["options"]})
        assert not rest
        if case["language"] == "csharp":
            assert options.csharp.unity
    assert len(manifest["reference"]["sources"]) == 12
    assert {r["target"] for r in engine.observations(manifest)
            if r["file"] == "scene/main.wesl" and r["line"] == 3} == {"util.wesl", "util/sample.wgsl"}


@pytest.mark.parametrize("bad", ["source", "observations", "duplicate", "path", "compiler", "license", "recipe"])
def test_manifest_tampering(tmp_path, bad):
    data = engine.load_manifest()
    case = data["fixtures"][0]
    if bad == "source":
        case["files"]["bare.wgsl"] += " "
    elif bad == "observations":
        data["observations_sha256"] = "0" * 64
    elif bad == "duplicate":
        data["fixtures"].append(case)
    elif bad == "path":
        case["files"]["../elsewhere"] = ""
        case["sha256"] = digest({k: v for k, v in case.items() if k != "sha256"})
    elif bad == "compiler":
        data["tools"]["clang"]["sha256"] = "xyz"
    elif bad == "recipe":
        data["reference"]["concatenations"]["restir_gi"].reverse()
    else:
        data["reference"]["license"] = ""
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        engine.load_manifest(path)


def test_observation_total_order_and_validation():
    row = dict(language="hlsl", variant="on", file="é.hlsl", line=2, form="hlsl-include",
               target="foo", kind="external")
    tied = dict(row, kind="path")
    encoded = trace.serialize_observations([row, tied])
    assert encoded == trace.serialize_observations([tied, row])
    assert encoded.isascii() and " " not in encoded
    for changes in (dict(line=True), dict(line=0), dict(kind=""), dict(target=""), dict(file="/tmp/x"),
                    dict(variant=None), dict(editor_guard=1), dict(offset=0)):
        with pytest.raises(ValueError):
            trace.serialize_observations([dict(row, **changes)])


def test_marker_errors_and_absolute_paths():
    for stdout in (MARKERS.replace('# 8 "main.hlsl" 2', ""), MARKERS.replace('# 8 "main', '# 8 "bad'),
                   MARKERS.replace('# 8 "main.hlsl" 2', '# 8 "main.hlsl" 1 2'), "", '# 3 "a" 2'):
        with pytest.raises(ValueError):
            trace.parse_clang_trace(stdout, INCLUDES, "v")
    stdout = '# 1 "/tree/main.hlsl"\n# 1 "/tree/sub/a b.h" 1 3\n# 12 "/tree/main.hlsl" 2\n'
    rows = trace.parse_clang_trace(stdout, ". /tree/sub/a b.h\n", "v", root="/tree")
    assert [(r["file"], r["line"], r["target"]) for r in rows] == [("main.hlsl", 11, "sub/a b.h")]


def test_missing_compilers(monkeypatch, capsys):
    monkeypatch.setattr(trace.shutil, "which", lambda name: None)
    assert engine.main(["--mode", "tools"]) == 0
    tools = json.loads(capsys.readouterr().out)["tools"]
    assert tools == [dict(status="unavailable", tool=name) for name in ("clang", "dotnet", "dxc", "godot")]
    assert trace.run_clang({"a": ""}, "a", 0)["status"] == "unavailable"
    assert engine.main(["--mode", "clang"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "unavailable"


def test_clang_invocation_and_cleanup(monkeypatch, tmp_path):
    from subprocess import CompletedProcess, TimeoutExpired

    case = fixture("clang")
    paths = []
    monkeypatch.setattr(trace.shutil, "which", lambda name: "/bin/clang")
    monkeypatch.setattr(trace.tempfile, "tempdir", str(tmp_path))

    def invoke(argv, *, cwd, env, **kwargs):
        assert argv == ["/bin/clang", "-E", "-x", "c++", "-nostdinc", "-H", "-DFEATURE=1",
                        "-Iinc", "--", "main.hlsl"]
        assert "CPATH" not in env and kwargs["timeout"] > 0
        paths.append(Path(cwd))
        for path, source in case["files"].items():
            assert (paths[-1] / path).read_bytes() == source.encode()
        if len(paths) > 1:
            raise TimeoutExpired(argv, 1)
        return CompletedProcess(argv, 0, MARKERS, INCLUDES)

    monkeypatch.setattr(trace.subprocess, "run", invoke)
    for status in ("ok", "failed"):
        result = trace.run_clang(case["files"], case["entry"], 1, ["inc"])
        assert result["status"] == status
        assert not paths[-1].exists()
    with pytest.raises(ValueError):
        trace.run_clang({"../escape": ""}, "../escape", 0)


def test_full_scoring_with_injected_candidates():
    manifest = engine.load_manifest()

    def candidates(case, variant):
        for field in ("observed", "extras"):
            for row in case["variants"][variant][field]:
                yield dict(language=case["language"], variant=variant,
                           **{k: v for k, v in row.items() if k != "reason"})

    report = engine.score_fixtures(manifest, candidates)
    assert report["status"] == "ok"
    assert report["observed"] == 44 and report["measured"] == 51
    assert len(report["conservative_extras"]) == 7
    assert {r["reason"] for r in report["conservative_extras"]} == {"inactive-arm", "independent-seed"}
    assert not report["unclassified_extras"] and not report["false_certainty"]
    assert engine.score_fixtures(manifest, lambda *_: [])["status"] == "failed"

    def drops_dead_arm(case, variant):
        return [r for r in candidates(case, variant) if r["target"] != "dead.hlsli"]

    dropped = engine.score_fixtures(manifest, drops_dead_arm)
    assert dropped["status"] == "failed" and not dropped["missing_observed"]
    assert [r["variant"] for r in dropped["missing_retained"]] == ["FEATURE=0", "FEATURE=1"]

    def unfinished(case, variant):
        raise NotImplementedError("scaffold")

    pending = engine.score_fixtures(manifest, unfinished)
    assert pending["status"] == "unavailable"
    assert len(pending["providers"]) == sum(len(c["variants"]) for c in manifest["fixtures"])


def test_wrong_variant_or_guard_cannot_cover_a_site():
    row = next(r for r in engine.observations(engine.load_manifest()) if r.get("editor_guard"))
    for other in (dict(row, variant="UNITY_EDITOR=0"), {k: v for k, v in row.items() if k != "editor_guard"}):
        result = engine.compare([row], [other])
        assert result["missing_observed"] == [row] and result["unclassified_extras"] == [other]
    assert engine.compare([row], [row, row])["measured"] == 1
    with pytest.raises(ValueError):
        engine.compare([], [row], [dict(row, reason="unexplained")])


def test_unsafe_certainty_is_scoped_to_variant():
    rejected = engine.observations({"fixtures": [fixture("unity-cycle")]})
    concrete = dict(rejected[0], kind="path", target="Assets/B/B.asmdef", form="cs-assembly")
    unrelated = dict(concrete, variant="another-project")
    report = engine.compare(rejected, [concrete, unrelated])
    assert report["status"] == "failed" and report["false_certainty"] == [concrete]


def test_cycle_requires_a_specific_rejection(monkeypatch):
    from goodfence.langs import registry
    from goodfence.source_io import LayerInputReadError

    def scan(*args, **kwargs):
        raise LayerInputReadError("Assets/B/B.asmdef", cause)

    monkeypatch.setattr(registry, "scan_engine", scan)
    case = fixture("unity-cycle")
    cause = "unity-assembly-cycle"
    assert engine.goodfence_observations(case, case["id"]) == engine.observations({"fixtures": [case]})
    cause = "malformed-json"
    with pytest.raises(ValueError, match="malformed-json"):
        engine.goodfence_observations(case, case["id"])


def test_real_registry_adapter_with_injected_dispatch(monkeypatch):
    from goodfence.langs import registry
    from goodfence.model import LayerCandidate, LayerRef, LayerSite, Roles

    def scan(lang, files, *, layer_sink, **kwargs):
        assert lang == "csharp"
        path = "Assets/Game/Tests/StillRuntime.cs"
        assert path in files
        layer_sink.bind_roles({path: Roles(frozenset({"runtime"}), frozenset({"runtime", "tests"}))})
        site = LayerSite(path, 1, 0, "cs-import", "")
        candidates = (LayerCandidate("external", "ns:UnityEditor", "external", "ns:UnityEditor"),
                      LayerCandidate("unresolved", "", "unresolved", ""))
        layer_sink.record(LayerRef(lang, path, site, "UnityEditor", candidates, editor_guard=True))
        return [], {}, {}, {}, []

    monkeypatch.setattr(registry, "scan_engine", scan)
    rows = engine.goodfence_observations(fixture("unity"), "unity")
    assert [(r["kind"], r["target"]) for r in rows if r.get("editor_guard")] == [
        ("unresolved", "UnityEditor"), ("external", "ns:UnityEditor")]
    assert {(r["form"], r["target"]) for r in rows if r["kind"] == "role"} == {
        ("source-role", "runtime"), ("destination-role", "runtime"), ("destination-role", "tests")}


def test_naga_span_mapping():
    recipes = engine.load_manifest()["reference"]["concatenations"]
    recipe = recipes["restir_gi"]
    parts = ["restir_temporal.wgsl", "restir_spatial.wgsl", "svgf.wgsl", "taau.wgsl"]
    assert recipe == ["common.wgsl", "\n", *parts]
    files = {"common.wgsl": b"header\n", **{name: name.encode() for name in parts}}
    files[parts[1]] = "é\nfn a() {}".encode()
    mapping = trace.concatenate(files, recipe)
    assert mapping.data == b"header\n\n" + b"".join(files[name] for name in parts)
    start = mapping.data.index(b"fn a")
    assert mapping.map_span(start, start + 4) == (parts[1], 2, 3, 7)
    end = len(mapping.data)
    assert mapping.map_span(end - 1, end)[0] == "taau.wgsl"
    for bounds in [(-1, 0), (7, 8), (6, 9), (start - 2, start), (start, start), (end, end + 1)]:
        with pytest.raises(ValueError):
            mapping.map_span(*bounds)
    for shader in ("raymarch", "volumetrics", "volumetrics_medium"):
        assert recipes[shader][:4] == ["common.wgsl", "\n", "common_occlusion.wgsl", "\n"]


def test_corpus_verification_fails_closed(tmp_path):
    with pytest.raises(ValueError):
        trace.wgsl_corpus(tmp_path)
    shader = tmp_path / "main.wgsl"
    shader.write_bytes(b"/* /* inner */")
    with pytest.raises(ValueError):
        trace.wgsl_corpus(tmp_path)
    shader.write_bytes(b"fn a() {}\n")
    ids = [("main.wgsl::a", 1)]
    reference = trace.wgsl_corpus(tmp_path, lambda sources: (ids, []))
    assert engine.verify_corpus(tmp_path, reference, lambda sources: (ids, []))["status"] == "ok"
    assert engine.verify_corpus(tmp_path, reference, lambda sources: ([], []))["status"] == "failed"

    def pending(sources):
        raise NotImplementedError("pending")

    assert engine.verify_corpus(tmp_path, reference, pending)["status"] == "unavailable"
    shader.write_bytes(b"fn a() {}\r\n")
    result = engine.verify_corpus(tmp_path, reference, pending)
    assert result["status"] == "failed" and result["expected"] == {"corpus_sha256": reference["corpus_sha256"]}


def test_cli_fixtures(capsys):
    assert engine.main(["--mode", "fixtures"]) == 0
    output = capsys.readouterr().out
    assert output == trace.compact(json.loads(output)) + "\n"
    assert json.loads(output)["observations"] == engine.observations(engine.load_manifest())
