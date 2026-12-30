"""Exercise real Unreal proposals, schema, closure, physical findings and drift gates."""
import hashlib
import json
from dataclasses import FrozenInstanceError, replace
from itertools import product

import pytest

from goodfence import compdb, ue
from goodfence.config import CONFIG_REL, CppSearch, GoodfenceConfig, parse_config
from goodfence.langs.registry import scan_repository
from goodfence.layer_config import compact_json
from goodfence.layers import LayerInputReadError, LayerSnapshot
from tests._kit import git_init_and_commit, git_stage_blob

ROLES = {
    "S": ("Runtime", "RuntimeNoCommandlet", "RuntimeAndProgram"),
    "K": ("CookedOnly",),
    "V": ("ServerOnly",),
    "C": ("ClientOnly", "ClientOnlyNoCommandlet"),
    "E": ("Editor", "EditorNoCommandlet", "EditorAndProgram", "UncookedOnly", "Developer", "DeveloperTool"),
    "P": ("Program",),
}


def write(root, p, data=""):
    file = root / p
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(data if isinstance(data, bytes) else data.encode())
    return file


def project(root, modules=None, plugin="", seed="file.cpp"):
    modules = modules or {"Game": "Runtime"}
    owner = root / plugin
    descriptor = owner.name + ".uplugin" if plugin else "Game.uproject"
    rows = [{"Name": d.split("/")[-1], "Type": role} for d, role in modules.items() if role]
    write(owner, descriptor, json.dumps({"Modules": rows}))
    for d in modules:
        m = d.split("/")[-1]
        write(owner, f"Source/{d}/{m}.Build.cs", b"\xff unchecked C#")
        if seed:
            write(owner, f"Source/{d}/{seed}")
    return root


def snapshot(root, **kwargs):
    return LayerSnapshot(root, GoodfenceConfig(**kwargs))


def policy(root, result):
    assert result.status_code == 0, result.manual
    text = 'schema = 1\nlanguages = ["cpp"]\n' + result.render_toml()
    config, error = parse_config(text)
    assert not error and (config.cpp, config.layer_rules) == (result.cpp, result.rules)
    write(root, CONFIG_REL, text)
    return config


def measure(root, config):
    result = scan_repository(root, config=config).layers
    assert result.status == "complete", result.input_errors
    return result


def test_new_plugin_and_dead_selector_exit_one(tmp_path):
    root = project(tmp_path)
    snap = snapshot(root)
    result = ue.propose_unreal(snap)
    config = policy(root, result)
    assert not ue.verify_unreal(result, config, snap)
    with pytest.raises(FrozenInstanceError):
        result.rules = ()
    write(root, "Source/Game/new.cpp")
    assert not ue.verify_unreal(result, config, snapshot(root))
    write(root, "Plugins/Category/New/New.uplugin", "{}")
    fresh = snapshot(root)
    new = ue.propose_unreal(fresh)
    assert new.cpp == result.cpp and new.rules == result.rules
    assert ("content-plugin", "Plugins/Category/New/New.uplugin") in new.reports
    assert ue.verify_unreal(new, config, fresh) == ("inventory",)
    assert "stale-proposal" in ue.verify_unreal(result, config, fresh)
    config = policy(root, new)
    r, = new.rules
    stale = replace(r, from_globs=(*r.from_globs, "Source/Removed/**"))
    drift = ue.verify_unreal(new, replace(config, layer_rules=(stale,)), fresh)
    assert drift == ("dead-selector", "rules")
    with (root / CONFIG_REL).open("a") as f:
        f.write(new.render_toml().splitlines()[0] + "\n")
    assert ue.verify_unreal(new, config, fresh) == ("inventory",)


def test_role_matrix_and_policy_identity(tmp_path):
    types = {role: group for group, roles in ROLES.items() for role in roles}
    root = project(tmp_path, {role: role for role in types})
    result = ue.propose_unreal(snapshot(root))
    config = policy(root, result)
    observed = {(s, t) for r in result.rules for s, t in product(r.from_globs, r.to_globs)}
    allowed_targets = dict(S="KVCPE", K="VCPE", V="CPE", C="VPE", P="", E="")
    assert observed == {(f"Source/{a}/**", f"Source/{b}/**") for a, b in product(types, repeat=2)
                        if types[b] in allowed_targets[types[a]]}
    sdk, = [r for r in result.rules if r.to_external]
    assert sdk.to_external == ("KismetCompiler/**", "UnrealEd/**")
    assert set(sdk.from_globs) == {f"Source/{r}/**" for r, g in types.items() if g in "SKVC"}
    assert all(r.langs == ("cpp",) and not r.waivable and not r.except_from for r in config.layer_rules)
    assert sdk.id == "ue-editor-sdk-" + hashlib.sha256(b'["","","editor-sdk","sdk"]').hexdigest()[:20] + "-001"
    assert result.inventory_sha256 == hashlib.sha256(compact_json(sorted(result.inventory)).encode()).hexdigest()
    assert all(("Game.uproject", r, f"Source/{r}/{r}.Build.cs", r) in result.inventory for r in types)


def test_classes_flat_and_sibling_grants(tmp_path):
    root = project(tmp_path, {"Gameplay/A": "Runtime", "B": "Runtime", "C": "Runtime"})
    a = "Source/Gameplay/A"
    for vis in ("Internal", "Private"):
        write(root, f"{a}/{vis}/Api.h")
    for p in ("Classes/U.h", "Public/U.hpp", "Flat.H"):
        write(root, f"{a}/{p}", '#include "Internal/Api.h"\n#include <Private/Api.h>')
    write(root, "Source/B/file.cpp", '#include "../Gameplay/A/Internal/Api.h"\n#include "../Gameplay/A/Private/Api.h"')
    snap = snapshot(root)
    result = ue.propose_unreal(snap)
    config = policy(root, result)
    search, = [s for s in result.cpp.search if s.from_globs == (a + "/**",)]
    assert search.include_roots == tuple(a + "/" + v for v in ("Private", "Internal", "Public", "Classes")) + (a,)
    assert not result.cpp.include_roots
    assert set(result.cpp.internal_headers) == {"A/**", "B/**", "C/**", "Public/**", "Private/**", "Classes/**", "Internal/**"}
    edges = measure(root, config).edges
    assert len(edges) == 8 and all(edge.kind == "path" for edge in edges)
    for rule in result.rules:
        for selector in ("Source/B/**", "Source/**", "Source/Z/**"):
            changed = replace(rule, except_from=(selector,))
            adjusted = replace(config, layer_rules=tuple(changed if r == rule else r for r in result.rules))
            drift = ue.verify_unreal(result, adjusted, snap)
            if rule.id.startswith("ue-internal-") and selector == "Source/B/**":
                assert not drift
                remaining = measure(root, adjusted).edges
                assert len(remaining) == 7
                assert any(e.source == "Source/B/file.cpp" and "/Private/" in e.target for e in remaining)
            else:
                assert drift


def test_third_party_and_same_public_names(tmp_path):
    root = project(tmp_path, {"Main": "Runtime", "ThirdParty/Lib": None, "ThirdParty/Tool": "Editor"})
    for d in ("Lib", "Tool"):
        write(root, f"Source/ThirdParty/{d}/Public/Foo/Api.h")
    write(root, "Source/ThirdParty/Lib/Private/detail.h")
    write(root, "Source/Main/file.cpp", "#include <Foo/Api.h>")
    result = ue.propose_unreal(snapshot(root))
    config = policy(root, result)
    assert dict((row[1], row[-1]) for row in result.inventory) == {
        "": "", "Main": "Runtime", "Lib": "ThirdParty", "Tool": "Editor"}
    assert dict(result.audits)["ambiguous-public"] == 1
    assert "Foo/**" in result.cpp.internal_headers
    assert any(r.id.startswith("ue-private-") for r in result.rules)
    assert not any("Source/ThirdParty/Lib/**" in r.from_globs for r in result.rules if r.to_external)
    assert {e.kind for e in measure(root, config).edges} == {"unresolved"}


@pytest.mark.parametrize("extra", [
    "Other.uproject", "Nested/P.uproject", "Plugins/A.uplugin", "Plugins/A/B.uplugin",
    "Plugins/A/Sub/C.uplugin", "Plugins/X/A.uplugin", "Plugins/X/a.uplugin", "Plugins/Orphan/Source/X/X.Build.cs",
    "Plugins/Orphan/Lost.h", "Source/Game/Nested/Nested.Build.cs", "Source/Lost.cpp", "Source/Empty/A.h",
    "Source/Game/game.Build.cs", "Source/X/X.Build.cs", "Source/P/Game/Game.Build.cs",
    "Source/ThirdParty/9x/9x.Build.cs", "Source/game/extra.h", "Source/Game/FILE.cpp",
    "source/Wrong/w.cpp", "Source/Game/é.h", "Plugins/A/source/Bad.cpp",
])
def test_incomplete_layouts(tmp_path, extra):
    root = project(tmp_path)
    write(root, "Plugins/A/A.uplugin", "{}")
    write(root, "Source/Game/e\u0301.h")
    if extra in {"Source/Game/game.Build.cs", "Source/game/extra.h", "Source/Game/FILE.cpp",
                 "source/Wrong/w.cpp", "Source/Game/é.h"}:
        git_init_and_commit(root, {}, "base")
        if extra == "Source/Game/é.h":
            git_stage_blob(root, "Source/Game/e\u0301.h", b"")
        git_stage_blob(root, extra, b"{}")
        with pytest.raises(LayerInputReadError, match="Git path collision"):
            snapshot(root)
        return
    write(root, extra, "{}")
    p = ue.propose_unreal(snapshot(root))
    assert p.status_code == 1 and p.manual and "Partial" in p.render_toml()


@pytest.mark.parametrize("modules", [
    {"X": "Max"}, {"X": "Other"}, {"X": None}, {"Game": "Runtime", "Sub/GAME": "Editor"},
    {"X": "Editor", "Other/X": "Runtime"},
])
def test_bad_modules(tmp_path, modules):
    assert ue.propose_unreal(snapshot(project(tmp_path, modules))).status_code == 1


def test_missing_renamed_and_wrong_case(tmp_path):
    root = project(tmp_path)
    marker = root / "Source/Game/Game.Build.cs"
    for new in ("Rename.Build.cs", "Game.build.cs", "Lost.cs"):
        marker.rename(marker.with_name(new))
        assert ue.propose_unreal(snapshot(root)).status_code == 1
        marker.with_name(new).rename(marker)
    write(root, "Source/Game.Target.cs", b"\xff")
    snap = snapshot(root)
    p = ue.propose_unreal(snap)
    assert not p.status_code and "Source/Game.Target.cs" not in snap.file_reads
    write(root, "Game.uproject", "{}")
    with pytest.raises((OSError, ValueError)):
        p.verify_inputs()


@pytest.mark.parametrize("invalid", [
    b'\xff', b'\xef\xbb\xbf\xef\xbb\xbf{}', b'{"x":{"a":1,"a":1}}', b'{}{}', b'[]',
    b'{"a":NaN}', b'{"a":1e999}', b'{"x":"\\ud800"}', b'{"Modules":null}', b'{"Modules":[3]}',
    b'{"Modules":[{"Name":"Game","Type":""}]}', b'{"Modules":[{"Name":null,"Type":"Editor"}]}',
    b'{"a":' + b'[' * 32 + b']' * 32 + b'}', b'{}' + b' ' * (1 << 20),
    json.dumps({"Modules": [{"Name": "Game", "Type": "Runtime"}] * 4097}).encode(),
])
def test_descriptor_error_is_fatal(tmp_path, invalid):
    write(project(tmp_path), "Game.uproject", invalid)
    p = ue.propose_unreal(snapshot(tmp_path))
    assert p.status_code == 2 and not p.render_toml()


def test_descriptor_limits_and_pinning(tmp_path):
    root = project(tmp_path)
    descriptor = root / "Game.uproject"
    doc = descriptor.read_text()
    descriptor.write_text('{"z":' + '[' * 31 + ']' * 31 + ',' + doc[1:], encoding="utf-8-sig")
    assert not ue.propose_unreal(snapshot(root)).status_code
    descriptor.unlink()
    descriptor.symlink_to(write(root, "data", doc))
    assert ue.propose_unreal(snapshot(root)).status_code == 2
    descriptor.unlink()
    descriptor.hardlink_to(root / "data")
    assert ue.propose_unreal(snapshot(root)).status_code == 2
    descriptor.unlink()
    write(root, "Game.uproject", doc)
    for i in range(16):
        write(root, f"Plugins/P{i}/P{i}.uplugin", "{}".ljust(1 << 20))
    assert ue.propose_unreal(snapshot(root)).status_code == 2
    for i in range(1024):
        write(root, f"Plugins/P{i}/P{i}.uplugin", "{}")
    assert ue.propose_unreal(snapshot(root)).status_code == 2


def database(snap, *variants):
    data = [{"directory": str(snap.repo), "file": file, "arguments": ["clang++", *flags, file]}
            for file, *flags in variants]
    db = write(snap.repo.parent, "args.json", json.dumps(data))
    return compdb.import_db(snap, dbs=(db,), colcon=(), mappings=(), scopes=(), unreal=True)


def test_unreal_db_reached_header_no_flat_seed(tmp_path):
    root = project(tmp_path / "repo", {"A": "Runtime", "B": "Editor"}, seed=None)
    tu = "Source/A/a.cpp"
    write(root, tu, '#include "Bridge.h"')
    write(root, "Source/A/Bridge.h", "#include <Twin.h>")
    write(root, "Source/A/Public/Twin.h")
    write(root, "Source/B/Public/Twin.h")
    write(root, "Source/B/Public/Orphan.h")
    snap = snapshot(root)
    db = database(snap, (tu, "-ISource/A/Public", "-ISource/B/Public"), (tu, "-ISource/B/Public"))
    assert not db.status_code and len(db.profiles) == 2
    p = ue.propose_unreal(snap, db)
    config = policy(root, p)
    assert p.cpp.search[:2] == db.profiles
    extra, = p.cpp.search[2:]
    assert extra.from_globs == ("Source/B/Public/Orphan.h",)
    assert extra.include_roots == ("Source/B/Public", "Source/B")
    assert not ue.verify_unreal(p, config, snap)
    found = measure(root, config)
    assert {e.target for e in found.edges} == {"Source/B/Public/Twin.h"}
    assert ("cross-module", "Source/A/Bridge.h", "Source/B/Public/Twin.h") in p.reports
    (tmp_path / "args.json").unlink()
    with pytest.raises(ValueError):
        p.verify_inputs()
    assert measure(root, config) == found
    write(root, "Source/A/Bridge.h", "")
    new = snapshot(root)
    rebuilt = ue.propose_unreal(new, database(new, (tu, "-ISource/A/Public", "-ISource/B/Public"),
                                            (tu, "-ISource/B/Public")))
    assert not rebuilt.status_code and "profiles-or-headers" in ue.verify_unreal(rebuilt, config, new)


def test_bare_angle_canaries_and_exclusions(tmp_path):
    root = project(tmp_path / "repo", {"A": "Runtime", "B": "Editor"}, seed=None)
    tu = "Source/A/a.cpp"
    text = "#include <InternalApi.h>\n#include <EdTool.h>\n#include <stdio.h>"
    write(root, "Source/A/Private/Other.h")  # The private boundary keeps B active despite exclusions.
    write(root, tu, text)
    write(root, "Source/B/Private/Nested/InternalApi.h")
    write(root, "Source/B/Public/Tools/EdTool.h")
    write(root, "Source/B/Public/Tools/stdio.h")
    snap = snapshot(root, exclude_dirs=("Nested",))
    db = database(snap, (tu,))
    result = ue.propose_unreal(snap, db)
    config = policy(root, result)
    assert {"stdio.h", "InternalApi.h"} <= set(result.cpp.internal_headers)
    assert "EdTool.h" not in result.cpp.internal_headers
    write(root, "Source/A/unprofiled.cpp", text)
    actual = measure(root, replace(config, exclude_dirs=("Nested",)))
    for source in (tu, "Source/A/unprofiled.cpp"):
        for family, name in (("private", "InternalApi.h"), ("tools", "EdTool.h"), ("tools", "stdio.h")):
            assert any(e.source == source and e.rule.startswith("ue-" + family + "-") and
                       e.kind == "unresolved" and name in e.target for e in actual.edges)
    newer = snapshot(root)
    assert ue.propose_unreal(newer, database(newer, (tu,))).status_code == 1


@pytest.mark.parametrize("flags,expected", [
    (["@file.rsp"], 1), (["-include-pch", "file.h"], 1), (["-include", "file.h"], 1),
    (["-include", "Intermediate/Build/SharedPCH.File.h"] * 4, 0),
    (["-include", "/opt/Definitions.File.h"] * 5, 1),
    (["-include", "/opt/Definitions.File.h"], 0),
])
def test_ubt_dispositions(tmp_path, flags, expected):
    snap = snapshot(project(tmp_path / "repo"))
    db = database(snap, ("Source/Game/file.cpp", *flags))
    assert db.status_code == ue.propose_unreal(snap, db).status_code == expected
    if not expected:
        assert dict(db.audits)["forced-header"] == len(flags) // 2


def test_chunk_cartesian_product_and_policy_caps(tmp_path):
    mods = {f"Source/{g}{n}": ("", g + str(n), g) for g in "SE" for n in range(257)}
    tools = [r for r in ue._rules(mods, dict.fromkeys(mods), ()) if r.id.startswith("ue-tools-")]
    assert [r.id[-3:] for r in tools] == ["001", "002", "003", "004"]
    assert [(len(r.from_globs), len(r.to_globs)) for r in tools] == [(256, 256), (256, 1), (1, 256), (1, 1)]
    root = project(tmp_path / "repo", {f"M{n}": "Runtime" for n in range(128)}, seed="Public/h.h")
    for i in range(128):
        write(root, f"Source/M{i}/Private/File.cpp")
    result = ue.propose_unreal(snapshot(root))
    assert result.status_code == 1 and ("rules-total", 257) in result.reports
    assert not result.rules


def test_split_header_profiles_and_combined_limit(tmp_path):
    root = project(tmp_path / "repo")
    for i in range(257):
        write(root, f"Source/Game/Public/H{i}.h")
    snap = snapshot(root)
    p = ue.propose_unreal(snap, database(snap, ("Source/Game/file.cpp",)))
    assert not p.status_code
    assert [len(s.from_globs) for s in p.cpp.search] == [1, 256, 1]
    assert [s.id[-3:] for s in p.cpp.search] == ["001", "001", "002"]
    project(root, {f"M{i}": "Runtime" for i in range(257)})
    result = ue.propose_unreal(snapshot(root))
    assert result.status_code == 1 and "profiles-limit" in dict(result.manual)


def test_observed_uht_and_takeover(tmp_path):
    root = project(tmp_path)
    write(root, "Source/Game/U.h", '#include "U.generated.h"\n#include "U.generated.h"\n#include "Later.h"')
    write(root, "Source/Game/NoInclude.h")
    write(root, "Source/Game/X.h", '#include "Other.generated.h"\n#include <X.generated.h>')
    write(root, "Source/Game/Y.h", '#include "Y.generated.h"')
    write(root, "vendor/Y.generated.h")
    write(root, "Source/Game/file.cpp", '#include "file.generated.h"')
    p = ue.propose_unreal(snapshot(root))
    assert not p.status_code and p.cpp.uht_generated_headers and not p.cpp.generated_headers
    assert dict(p.audits) == {"uht-candidate": 2, "uht-duplicate": 4, "uht-non-final": 3,
                              "uht-mismatch": 3, "tracked-takeover": 1, "unresolved": 5}
    assert not any("NoInclude" in str(row) for row in p.reports)


def test_no_uht_policy_growth_at_scale(tmp_path):
    root = project(tmp_path)
    start, policies = 0, set()
    for total in (1, 500, 15000):
        for n in range(start, total):
            write(root, f"Source/Game/Public/H{n}.h", f'#include "H{n}.generated.h"')
        p = ue.propose_unreal(snapshot(root))
        assert not p.status_code and dict(p.audits)["uht-candidate"] == total
        policies.add(p.render_toml())
        start = total
    assert len(policies) == 1


def test_cycle_editor_arms_and_portability(tmp_path):
    root = project(tmp_path, {"A": "Runtime", "B": "Editor", "C": "Developer"}, seed="Public/File.h")
    project(root, {"P": "Runtime"}, plugin="Plugins/Cat/Plug")
    write(root, "Plugins/Cat/Plug/Source/P/file.cpp", '#include "../../../../../Source/A/Public/File.h"')
    write(root, "Source/A/Public/File.h", """
#if WITH_EDITOR
#include "../../B/Public/File.h"
#if WITH_EDITORONLY_DATA
#include <UnrealEd/Widget.h>
#endif
#else
#include "../../C/Public/File.h"
#endif
""")
    for m in ("B", "C"):
        write(root, f"Source/{m}/Public/File.h", '#include "../../A/Public/File.h"')
    p = ue.propose_unreal(snapshot(root))
    config = policy(root, p)
    actual = measure(root, config)
    assert {e.target for e in actual.edges} == {"Source/B/Public/File.h", "Source/C/Public/File.h", "UnrealEd/Widget.h"}
    assert p.recommendations == (("portability", "Plugins/Cat/Plug/Source/P/file.cpp", "Source/A/Public/File.h"),)
    assert ("scc", ("Source/A", "Source/B", "Source/C"), ("Source/A", "Source/B", "Source/A")) in p.reports
    assert ("public-outgoing", "Source/A/Public/File.h", 2) in p.reports
    assert ("incoming", 3, "Source/A/Public/File.h") in p.reports
    assert dict(p.audits)["cross-module"] == 5


def test_verify_reviewed_additions_and_drift(tmp_path):
    root = project(tmp_path)
    write(root, "Source/Game/Private/Api.h")
    snap = snapshot(root)
    p = ue.propose_unreal(snap)
    config = policy(root, p)
    cpp = p.cpp
    profile, = cpp.search
    manual = CppSearch("other", ("src/**",), ())
    ok = replace(cpp, external_headers=("SDK/**",), generated_headers=("Autogen.h",), search=(*cpp.search, manual))
    assert not ue.verify_unreal(p, replace(config, cpp=ok), snap)
    for change in (
        dict(external_headers=("Api.h",)), dict(generated_headers=("Api.h",)),
        dict(internal_headers=()), dict(uht_generated_headers=False), dict(include_roots=("Source",)),
        dict(search=(replace(profile, include_roots=profile.include_roots[::-1]),)),
        dict(search=(profile, replace(manual, from_globs=("Source/**",)))),
        dict(search=()), dict(search=(profile, replace(manual, id="db-unknown"))),
    ):
        assert ue.verify_unreal(p, replace(config, cpp=replace(cpp, **change)), snap)


def test_hidden_source_excluded_plugin_and_exception(tmp_path):
    root = project(tmp_path)
    project(root, {"Adapter": "Editor"}, plugin="Plugins/vendor/Adapter", seed="Thing.h")
    snap = snapshot(root)
    p = ue.propose_unreal(snap)
    assert p.status_code == 1 and dict(p.manual)["hidden-seed"] == 1
    assert any(name == "Adapter" for _, name, _, _ in p.inventory)
    write(root, "Source/Game/Internal/Unstable.h")
    snap = snapshot(root)
    p = ue.propose_unreal(snap)
    config = policy(root, p)
    r, = [r for r in p.rules if r.id.startswith("ue-internal-")]
    exc = replace(r, except_from=r.from_globs)
    cfg = replace(config, layer_rules=tuple(exc if x == r else x for x in config.layer_rules))
    assert "hidden-seed" in ue.verify_unreal(p, cfg, snap)
    assert tuple(p.disclosures(cfg)) == (("except_from", r.id, r.from_globs[0]),)


def test_suffix_evidence_and_reviewed_additions(tmp_path):
    root = project(tmp_path)
    write(root, "misc/SDK/Found.h")
    write(root, "vendor/Takeover.h")
    write(root, "Source/Game/file.cpp", "#include <SDK/Found.h>")
    snap = snapshot(root)
    p = ue.propose_unreal(snap)
    config = policy(root, p)
    cfg = replace(config, cpp=replace(config.cpp, external_headers=("SDK/**",),
                                     generated_headers=("Export.h", "Takeover.h")))
    assert tuple(p.disclosures(cfg)) == (("external", "SDK/**"), ("generated", "Export.h"),
                                         ("stale-generated", "Takeover.h"))
    assert ue.verify_unreal(p, cfg, snap) == ("reclassified-unknown",)


def test_reverse_lexical_nested_plugin_and_missing_inventory(tmp_path):
    root = project(tmp_path)
    snap = snapshot(root)
    p = ue.propose_unreal(snap)
    cfg = policy(root, p)
    write(root, CONFIG_REL, (root / CONFIG_REL).read_text().replace("# goodfence-ue-", "# unknown-"))
    assert ue.verify_unreal(p, cfg, snap) == ("inventory",)
    write(root, "Plugins/Z/Z.uplugin", "{}")
    write(root, "Plugins/Z/A/A.uplugin", "{}")
    assert ue.propose_unreal(snapshot(root)).status_code == 1


def test_private_consumer_resolves_across_db_variants(tmp_path):
    root = project(tmp_path / "repo", {"A": "Runtime", "B": "Editor"}, seed=None)
    tu = "Source/A/use.cpp"
    write(root, tu, "#include <InternalApi.h>\n#include <EdTool.h>")
    write(root, "Source/A/Public/InternalApi.h")
    write(root, "Source/B/Private/InternalApi.h")
    write(root, "Source/B/Public/EdTool.h")
    snap = snapshot(root)
    db = database(snap, (tu, "-ISource/A/Public"), (tu, "-ISource/B/Private", "-ISource/B/Public"))
    p = ue.propose_unreal(snap, db)
    cfg = policy(root, p)
    edges = measure(root, cfg).edges
    assert any(e.rule.startswith("ue-private-") and e.target == "Source/B/Private/InternalApi.h" for e in edges)
    assert any(e.rule.startswith("ue-tools-") and e.target == "Source/B/Public/EdTool.h" for e in edges)
    assert any(e.kind == "unresolved" and "EdTool.h" in e.target for e in edges)


def test_direct_roots_require_review_even_without_digest_change(tmp_path):
    root = project(tmp_path)
    snap = snapshot(root)
    proposal = ue.propose_unreal(snap)
    cfg = policy(root, proposal)
    write(root, "Source/Game/Public/Foo.h")
    current = snapshot(root)
    fresh = ue.propose_unreal(current)
    assert proposal.inventory_sha256 == fresh.inventory_sha256
    assert "profiles-or-headers" in ue.verify_unreal(fresh, cfg, current)


def test_shortest_directed_witness_and_incoming_limit(tmp_path):
    graph = {"A": ("B",), "B": ("C",), "C": ("A", "D"), "D": ("C",)}
    assert min(ue._cycle(tuple(graph), graph), key=lambda r: (len(r), r)) == ("C", "D", "C")
    root = project(tmp_path)
    for i in range(24):
        write(root, f"Source/Game/Public/{i:02}.h")
    write(root, "Source/Game/file.cpp", "".join(f"#include <{i:02}.h>\n" for i in range(24)))
    write(root, "Source/Game/more.cpp", "#include <23.h>\n#include <23.h>")
    p = ue.propose_unreal(snapshot(root))
    incoming = {r[2]: r[1] for r in p.reports if r[0] == "incoming"}
    assert len(incoming) == 20 and incoming["Source/Game/Public/23.h"] == 2
    assert "Source/Game/Public/19.h" not in incoming


def test_descriptor_only_plugin_and_orphan_with_library(tmp_path):
    root = project(tmp_path)
    plugin = "Plugins/Widgets/Gui"
    project(root, {"ThirdParty/X": None}, plugin=plugin, seed="Private/Glue.h")
    p = ue.propose_unreal(snapshot(root))
    assert not p.status_code
    assert any(row[1] == "X" and row[-1] == "ThirdParty" for row in p.inventory)
    (root / plugin / "Gui.uplugin").unlink()
    assert ue.propose_unreal(snapshot(root)).status_code == 1


def test_marker_must_be_a_comment_and_rules_share_cap(tmp_path):
    root = project(tmp_path)
    snap = snapshot(root)
    p = ue.propose_unreal(snap)
    config = policy(root, p)
    marker = p.render_toml().splitlines()[0]
    text = (root / CONFIG_REL).read_text().replace(marker, f'target = """\n{marker}\n"""')
    revised, err = parse_config(text)
    assert not err
    write(root, CONFIG_REL, text)
    assert ue.verify_unreal(p, revised, snap) == ("inventory",)
    policy(root, p)
    extras = tuple(replace(p.rules[0], id=f"other-{i:03}", langs=("python",)) for i in range(256))
    assert "rules" in ue.verify_unreal(p, replace(config, layer_rules=extras + p.rules), snap)


def test_docs_ros2_config_roundtrip():
    from pathlib import Path
    text = (Path(__file__).parents[1] / "docs/ROS2.md").read_text()
    example = text.split("```toml\n")[1].split("```")[0]
    assert example.startswith("schema = 2\n")
    # This engine refuses version 2, and all other settings of the example mean the same in both.
    config, err = parse_config(example.replace("schema = 2", "schema = 1", 1))
    assert not err
    assert {r.id for r in config.layer_rules} == {"rt-isolation", "no-sim-cheat"}
    assert config.cpp.generated_headers == ("robot_msgs/msg/command.hpp",)
