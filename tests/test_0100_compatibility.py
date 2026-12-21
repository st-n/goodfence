"""Review selection, impact attribution and rename permissions at the engine boundary."""

from collections import Counter
from dataclasses import replace
from datetime import date
from itertools import product

import pytest

from goodfence import impact, policy_rename as rename
from goodfence.config import AUTO_LANGS, SHADER_LANGS, GoodfenceConfig
from goodfence.engine_config import Csharp, Gdshader, Hlsl, Wgsl
from goodfence.langs.registry import LANG_REGISTRY
from goodfence.model import CloneFamily, LayerKey, LayerRule
from goodfence.policy_diff import PolicyBundle
from goodfence.review import pack
from tests._kit import git_commit_all, git_init_and_commit


SHADERS = {ext: lang for lang in SHADER_LANGS for ext in LANG_REGISTRY[lang][0]}
UNITY = (".cs", ".asmdef", ".asmref", ".asmdef.meta")
FORBIDDEN = "goodfence-layer-forbidden"


def test_review_auto_suffixes_and_assets():
    assert AUTO_LANGS == ("rust", "python", "cpp", "csharp", "jsts", "mobile")
    legacy = {ext: lang for lang in AUTO_LANGS for ext in LANG_REGISTRY[lang][0]}
    legacy.update({".kt": "kotlin", ".kts": "kotlin", ".swift": "swift"})
    assert pack._LANG_BY_SUFFIX == legacy
    for ext in (*legacy, *SHADERS, ".shader", ".asmdef"):
        path = ("src/Logo" + ext.upper()).encode()
        assert pack._is_asset(b"\x00PNG", "100644", path) == (ext not in legacy)
        assert not pack._is_asset(b"\x00PNG", "100755", path)
        assert not pack._is_asset(b"text", "100644", path)


def test_review_context_stays_legacy_even_with_explicit_selection(tmp_path):
    base = git_init_and_commit(tmp_path, {
        ".goodfence/config.toml": 'languages = ["wgsl", "python"]\n',
        "old.wgsl": "fn DrawWater() {}\n", "call.wgsl": "fn main() { DrawWater(); }\n",
        "old.py": "def draw_water(): pass\n", "call.py": "draw_water()\n",
    })
    (tmp_path / "old.wgsl").write_text("fn DrawSky() {}\n")
    (tmp_path / "old.py").write_text("def draw_sky(): pass\n")
    git_commit_all(tmp_path, "change definitions")
    evidence = pack.build_evidence_pack(tmp_path, target_ref=base, include_context=True)
    assert {e["path"] for e in evidence.manifest["entries"] if e["status"] == "context"} == {"call.py"}


def test_impact_attribution_and_count_limits():
    for ext, lang in (SHADERS | {".asmref": "csharp", ".asmdef": "csharp", ".shader": "unknown"}).items():
        assert impact.attribute([(FORBIDDEN, "src/a" + ext.upper(), "HARD FAIL")]) == (FORBIDDEN, lang)
    counts = {(f"2026-{month:02}", lang, rule, event): impact.COUNT_MAX
              for month, lang, rule, event in product(range(1, 13), impact.LANGS, impact.RULES, impact.EVENTS)}
    text = impact.dump_counts(counts)
    assert len(counts) == impact.ROWS_CAP == 5_616
    assert len(text) == 398_954 < impact.COUNTS_CAP == 390 * 1024
    assert impact.parse_counts(text) == counts
    counts["2027-01", "wgsl", FORBIDDEN, "blocked"] = 1
    with pytest.raises(ValueError, match="invalid local counts"):
        impact.parse_counts(impact.dump_counts(counts))


def _bundle(lang, ext):
    rule = LayerRule("boundary", (lang,), ("app/**",), ("lib/**",), (), (), True, "Separate layers.", True)
    cfg = GoodfenceConfig(languages=(lang,), layer_rules=(rule,))
    edge = LayerKey(rule.id, lang, "app/a" + ext, "path", "lib/b" + ext)
    waiver = {"rule": FORBIDDEN, "id": "W-1", "reason": "Migration", "expires": "2026-12-12",
              "symbol": replace(edge, source="app/c" + ext).canonical_json()}
    return PolicyBundle(True, True, None, None, None, None, cfg, {}, [], [], [waiver], (), "",
                        layer_edges=frozenset({edge}))


@pytest.mark.parametrize("lang, ext, resolver", [
    ("wgsl", ".wesl", Wgsl(package_root="src")),
    ("hlsl", ".hlsli", Hlsl(include_roots=("include",))),
    ("gdshader", ".gdshaderinc", Gdshader(project_root="game")),
    ("csharp", ".asmdef", Csharp(unity=True)),
])
def test_impact_requires_equivalent_rule_and_resolver(lang, ext, resolver):
    before = _bundle(lang, ext)
    cfg = before.config
    rule, = cfg.layer_rules
    after = replace(before, layer_edges=frozenset(), waivers_raw=[])

    def credits(config, day=13):
        measured = Counter()
        impact._compare(before, replace(after, config=config), date(2026, 12, day), measured)
        return measured["forbidden_rows"], measured["waivers_closed"], measured["closed_already_expired"]

    assert credits(cfg) == (1, 1, 1)
    assert credits(cfg, 12) == (1, 1, 0)
    assert credits(replace(cfg, engine=replace(cfg.engine, **{lang: resolver}))) == (0, 0, 0)
    other = {"wgsl": Wgsl(package_root="src")} if lang != "wgsl" else {"csharp": Csharp(unity=True)}
    assert credits(replace(cfg, engine=replace(cfg.engine, **other))) == (1, 1, 1)
    assert credits(replace(cfg, layer_rules=(replace(rule, reason="Updated."),))) == (1, 1, 1)
    assert credits(replace(cfg, layer_rules=(replace(rule, to_globs=("other/**",)),))) == (0, 0, 0)
    assert credits(replace(cfg, layer_rules=())) == (0, 0, 0)


def test_distinct_shader_and_unity_roles():
    roles = [rename._layer_path_role("path/old" + ext) for ext in (*SHADERS, *UNITY, ".meta")]
    assert len(set(roles)) == len(roles)


@pytest.mark.parametrize("ext, lang", sorted(SHADERS.items()))
def test_workspace_nodes_and_cycle_symbols(ext, lang):
    old, new = "app/a" + ext, "tests/Renamed" + ext.upper()
    graph = f"{lang}:workspace"
    entry = {"modules": 2, "in_cycle": 1, "acyclic": ["other" + ext], "cyclic": [old]}
    waiver = {"rule": "goodfence-cycle-new", "symbol": f"{graph}::{old}"}
    bundle = replace(_bundle(lang, ext), baseline_doc={"cycles": {graph: entry}}, waivers_raw=[waiver])
    result = rename.remap_policy_for_renames(bundle, {old: new}, {old: ""}, {new: ""})
    assert result.baseline_doc["cycles"] == {graph: {**entry, "cyclic": [new]}}
    assert result.waivers_raw == [{**waiver, "symbol": f"{graph}::{new}"}]


@pytest.mark.parametrize("ext, other", [
    (".wgsl", ".wesl"), (".hlsli", ".hlsl"), (".gdshader", ".gdshaderinc"), (".wesl", ".compute"),
    (".asmdef", ".asmref"), (".asmref", ".cs"), (".asmdef.meta", ".meta"), (".cs", ".asmdef"),
])
def test_no_permission_transport_across_roles(tmp_path, ext, other):
    lang = SHADERS.get(ext, "csharp")
    bundle = _bundle(lang, ext)
    old, new = "app/a" + ext, "app/z" + other
    base = git_init_and_commit(tmp_path, {old: "same contents\n"})
    (tmp_path / old).rename(tmp_path / new)
    head = git_commit_all(tmp_path, "cross role")
    assert rename.collect_layer_rename_pairs(tmp_path, base, head) == ({}, None)
    pairs = {old: new, "app/c" + ext: "app/y" + other}
    assert rename.transport_layer_policy(bundle, pairs) == (bundle, {})
    family = CloneFamily("cf-1", 80, (old + "::f", "other::g"))
    legacy = replace(bundle, baseline_families=[family], variants=[{"members": list(family.members), "parity": old}],
                     waivers_raw=[{"rule": "goodfence-file-size-limit", "symbol": old}])
    assert rename.remap_policy_for_renames(legacy, pairs, {old: ""}, {new: ""}) == legacy


@pytest.mark.parametrize("ext", [".wgsl", ".compute", ".gdshaderinc", *UNITY])
def test_same_role_transports_exact_edge_and_waiver(tmp_path, ext):
    bundle = _bundle(SHADERS.get(ext, "csharp"), ext)
    files = {p + ext: p + "\n" for p in ("app/a", "app/c", "lib/b")}
    base = git_init_and_commit(tmp_path, files)
    pairs = {path: path.replace("/", "/new-") for path in files}
    for old, new in pairs.items():
        (tmp_path / old).rename(tmp_path / new)
    head = git_commit_all(tmp_path, "same role")
    assert rename.collect_layer_rename_pairs(tmp_path, base, head) == (pairs, None)
    moved, keys = rename.transport_layer_policy(bundle, pairs)
    edge, = bundle.layer_edges
    expected = replace(edge, source=pairs[edge.source], target=pairs[edge.target])
    assert moved.layer_edges == {expected}
    waiver = replace(expected, source=pairs["app/c" + ext])
    assert moved.waivers_raw == [{**bundle.waivers_raw[0], "symbol": waiver.canonical_json()}]
    assert len(keys) == 2
    assert rename.transport_layer_policy(bundle, {edge.source: "app/c" + ext}) == (bundle, {})
