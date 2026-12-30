"""Physical extraction, profile closure and snapshot boundaries for Wave 1B."""

from collections import Counter

import pytest

from goodfence.cache_fields import validate_fields
from goodfence.cache_ir import decode_record, encode_record
from goodfence.engine_config import EngineOptions, Gdshader, Hlsl, Mount, Search
from goodfence.langs._include_layers import include_ops, resolve_includes
from goodfence.layer_match import EngineContext
from goodfence.layers import LayerCollector
from goodfence.model import BlobFacts, ErrorFact, LayerRule
from goodfence.source_io import LayerInputReadError, snapshot_dirs


def facts(lang, text):
    decl, ops, errors = include_ops(lang, text)
    assert not decl
    normalized = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    for op in ops:
        assert op.tag == ("hlsl-include" if lang == "hlsl" else "gd-include")
        validate_fields(op.tag, op.args, normalized.count("\n") + 1, len(normalized), "layer")
    blob = BlobFacts(0, 0, False, (), (), decl, (), ops, errors)
    key = bytes(32)
    assert decode_record(encode_record(key, blob), key, expected_text=normalized) == blob
    return blob


def rows(lang, text):
    blob = facts(lang, text)
    assert not blob.errors
    return [op.args for op in blob.layer_ops]


@pytest.mark.parametrize("lang", ["hlsl", "gdshader"])
def test_logical_directives_and_physical_coordinates(lang):
    src = (
        '/* é #include "x" */\n'
        'const char *s = "#include"; #include "decoy"\n'
        '// splice \\\n#include HIDDEN\n'
        '#define D \\\n#include HIDDEN\n'
        '#if 0\n'
        '  /* prefix */ #inc\\ \nlude /* a */ "mu\\\nlti" // trail\n'
        '#elif B\n# include MAKE(/* gap */VAR)\n'
        '#else\n#ifndef C\n#include "other"\n#endif\n#endif\n'
        '#ifdef D\n#include NAME\n#endif\n'
        '#include "é"'
    )
    assert rows(lang, "\ufeff" + src.replace("\n", "\r\n")) == [
        (8, src.index("#inc\\"), '"multi"', "multi", "quote", 1),
        (12, src.index("# include"), "MAKE( VAR)", None, "none", 3),
        (15, src.index('#include "other"'), '"other"', "other", "quote", 1),
        (19, src.index("#include NAME"), "NAME", None, "none", 3),
        (21, src.rindex("#"), '"é"', "é", "quote", 0),
    ]


def test_hlsl_unsupported_forms_and_flag_translation():
    src = (
        'import Mod;\n#include_with_pragmas <dir/a.h>\n'
        '#if 0\n#include_next "x"\n#import <y>\n#embed "z" limit(5)\n#endif\n'
        '#include HEADER\n??=include "tri"\n'
    )
    result = rows("hlsl", src)
    assert [row[2:] for row in result[:-1]] == [
        ("<dir/a.h>", "dir/a.h", "angle", 0),
        ('"x"', None, "none", 3),
        ("<y>", None, "none", 3),
        ('"z" limit(5)', None, "none", 3),
        ("HEADER", None, "none", 2),
    ]
    line, offset, operand, *fields = result[-1]
    assert (line, offset) == (9, src.index("??="))
    assert operand.startswith("trigraph:") and fields == [None, "none", 2]
    for row in rows("hlsl", '#include "a??/b"'):
        assert row[3:] == (None, "none", 2)


@pytest.mark.parametrize("lang", ["hlsl", "gdshader"])
@pytest.mark.parametrize("bad,cause", [("\0", "nul-byte"), ("\ud800", "invalid-utf8")])
def test_invalid_source(lang, bad, cause):
    assert include_ops(lang, bad) == ((), (), (ErrorFact(cause, None),))


def test_gd_only_recognizes_include():
    src = '#import "a"\n#include_with_pragmas "b"\n#include_next "c"\n#include "res://d"'
    assert rows("gdshader", src) == [(4, src.rindex("#"), '"res://d"', "res://d", "quote", 0)]


@pytest.mark.parametrize("lang", ["hlsl", "gdshader"])
@pytest.mark.parametrize("bad", [
    "#else", "#elif X", "#endif", "#ifdef X", "#if X\n#else\n#else\n#endif", "#if X\n#else\n#elif Y\n#endif",
    "#include", '#include ""', '#include "broken', "#include /* never closed", '#include "x" junk',
])
def test_invalid_directives_keep_earlier_operations(lang, bad):
    blob = facts(lang, '#include "ok"\n' + bad)
    assert [op.args[3] for op in blob.layer_ops] == ["ok"]
    error, = blob.errors
    assert isinstance(error, ErrorFact) and error.line_or_none >= 2


@pytest.mark.parametrize("bad", ["#if\n#endif", "#ifdef A B\n#endif", "#if A\n#else x\n#endif",
                                  "#ifndef\n#endif", "#if A\n#elif\n#endif", "#if A\n#endif junk"])
def test_gd_malformed_condition(bad):
    assert facts("gdshader", bad).errors


@pytest.mark.parametrize("lang", ["hlsl", "gdshader"])
def test_hard_lexical_limits(lang):
    src = "#if 0\n" * 512 + "#include " + "é" * 4096 + "\n#endif" * 512
    assert rows(lang, src)[0][-1] == 3
    assert facts(lang, "#if X\n" + src + "\n#endif").errors[0].cause.endswith("-cap")
    assert facts(lang, src.replace("é", "éb", 1)).errors[0].cause == "layer-operand-cap"


def context(files, seeds, hlsl=Hlsl(), root=".", blocked=None):
    options = EngineOptions(hlsl=hlsl, gdshader=Gdshader(root))
    return EngineContext(frozenset(files), frozenset(seeds), snapshot_dirs(files), blocked or {}, (),
                         options, pytest.fail, pytest.fail)


def resolve(files, seeds, *, lang="hlsl", **options):
    ctx = context(files, seeds, **options)
    loaded = {}

    def load(path):
        if path not in loaded:
            loaded[path] = facts(lang, files[path])
        return loaded[path]

    refs = list(resolve_includes(lang, ctx, ctx.eligible, load))
    return refs, ctx, set(loaded)


def endpoints(ref):
    return [(c.kind, c.target) for c in ref.candidates]


def includes(*names):
    return "".join(f'#include "{name}"\n' for name in names)


def test_virtual_mounts_and_unity_identity_are_exclusive():
    names = (
        "/Plugin/Foo/file", "/Plugin/FooBar/file", "/A+1/Company.Lib/a-b/file", "/App/file",
        "Assets/local", "Packages/pkg/local", "Packages/pkg.ex/local", "AssetsExtra/local",
    )
    mounts = (Mount("/Plugin/Foo", "foo"), Mount("/A+1/Company.Lib/a-b", "deep"),
              Mount("/App", "."), Mount("Packages/pkg", "vendored"))
    files = dict.fromkeys((
        "foo/file", "foo/Bar/file", "deep/file", "file", "Assets/local", "app/Assets/local",
        "Packages/pkg/local", "vendored/local", "Packages/pkg.ex/local", "app/AssetsExtra/local",
        "app/Plugin/FooBar/file", "app/Packages/pkg.ex/local",
    ), "")
    files["app/main.hlsl"] = includes(*names) + "#include </App/file>\n"
    refs, _, _ = resolve(files, ["app/main.hlsl"], hlsl=Hlsl(mount=mounts))
    assert [endpoints(ref) for ref in refs] == [
        [("path", "foo/file")], [("unresolved", "")], [("path", "deep/file")], [("path", "file")],
        [("path", "Assets/local")], [("path", "vendored/local")], [("path", "Packages/pkg.ex/local")],
        [("path", "app/AssetsExtra/local")], [("path", "file")],
    ]


def test_mount_replaces_identity_even_on_miss():
    files = {"a.hlsl": includes("Assets/x", "Assets/y"), "Assets/x": "", "Assets/y": "", "new/x": ""}
    refs, _, _ = resolve(files, ["a.hlsl"], hlsl=Hlsl(mount=(Mount("Assets", "new"),)))
    assert [endpoints(ref) for ref in refs] == [[("path", "new/x")], [("unresolved", "")]]


@pytest.mark.parametrize("name", ["/Plugin/Foo/../x", "/Other/../x", "Assets/../x", "Packages/pkg/../x"])
def test_virtual_parent_rejected(name):
    files = {"main.hlsl": includes(name), "lib/x": ""}
    with pytest.raises(LayerInputReadError, match="unsafe-path"):
        resolve(files, ["main.hlsl"], hlsl=Hlsl(mount=(Mount("/Plugin/Foo", "lib"),)))


def test_external_exact_and_prefix_after_local_search():
    config = Hlsl(("lib",), ("a", "sdk/**", "/Engine/Generated/**", "Packages/sdk/**"))
    src = (
        "#include <a>\n#include <b>\n#include <sdk/a>\n#include <sdk/sub/b>\n"
        + includes("a", "abc", "sdk", "sdk2/b", "/Engine/Generated/h", "Packages/sdk/h")
        + '#include_next "a"\n#include COMPUTED\n'
    )
    files = {"main.hlsl": src, "a": "", "b": "", "lib/sdk/a": ""}
    refs, _, _ = resolve(files, ["main.hlsl"], hlsl=config)
    assert [endpoints(ref) for ref in refs] == [
        [("external", "a")], [("unresolved", "")], [("path", "lib/sdk/a")], [("external", "sdk/sub/b")],
        [("path", "a")], [("unresolved", "")], [("unresolved", "")], [("unresolved", "")],
        [("external", "/Engine/Generated/h")], [("external", "Packages/sdk/h")],
        [("unresolved", "")], [("unresolved", "")],
    ]


def test_profiles_preserve_independent_miss_and_ordered_root_search():
    profiles = (Search("game", ("app/**",), ("inc", "last"), ("quote",)), Search("other", ("**/a.hlsl",), ()))
    files = {
        "app/a.hlsl": includes("x") + "#include <x>\n", "quote/x": "", "inc/x": "", "last/x": "",
        "b.compute": includes("x"), "flat/x": "",
    }
    refs, ctx, _ = resolve(files, ["app/a.hlsl", "b.compute"], hlsl=Hlsl(("flat",), search=profiles))
    assert Counter(c.target for ref in refs for c in ref.candidates) == Counter(["quote/x", "inc/x", "", "", "flat/x"])
    rule = LayerRule("deny", ("hlsl",), ("app/**",), ("inc/**",), (), (), True, "Boundary.")
    collector = LayerCollector((rule,))
    collector.bind_engine(ctx)
    for ref in refs:
        collector.record(ref)
    report, = collector.finish().rule_reports
    assert (report.reference_count, report.unresolved_reference_count) == (2, 2)
    assert {edge.key.target for edge in report.edges} == {
        "inc/x", '["hlsl-include","\\"x\\""]', '["hlsl-include","<x>"]',
    }
    for edge in report.edges:
        assert ("game" if edge.key.kind == "path" else "other") in edge.sites[0].provenance


def test_fold_alternatives_preserved_until_first_exact_hit():
    files = {
        "app/main.HLSL": includes("x", "y", "cafe\u0301"), "app/X": "", "app/y": "", "app/Y": "",
        "app/café": "", "one/X": "", "One/X": "", "two/x": "", "three/x": "", "two/y": "",
    }
    refs, _, _ = resolve(files, ["app/main.HLSL"], hlsl=Hlsl(("one", "two", "three")))
    assert [set(endpoints(ref)) for ref in refs] == [
        {("path", name) for name in ("app/X", "one/X", "One/X", "two/x")},
        {("path", "app/y")}, {("path", "app/café")},
    ]


@pytest.mark.parametrize("name", ["link/x", "link/../x", "LINK/x"])
def test_blocked_search_fails_before_fallback(name):
    files = {"app/main.hlsl": includes(name), "lib/x": "", "lib/link/x": ""}
    with pytest.raises(LayerInputReadError, match="symlink"):
        resolve(files, ["app/main.hlsl"], hlsl=Hlsl(("lib",), ("link/**",)), blocked={"app/link": "symlink"})


def test_ancestor_union():
    files = {
        "app/a.hlsl": includes("m.hlsli"), "mid/m.hlsli": includes("x.hlsli"),
        "app/x.hlsli": "", "secret/x.hlsli": "",
    }
    refs, _, loaded = resolve(files, files, hlsl=Hlsl(("mid", "secret")))
    mid, = (ref for ref in refs if ref.source == "mid/m.hlsli")
    assert set(endpoints(mid)) == {("path", "app/x.hlsli"), ("path", "secret/x.hlsli")}
    assert loaded == files.keys()


def test_late_ancestors_flow_through_existing_and_new_edges_and_cycles():
    files = {
        "mid/m.hlsli": includes("n.inc"), "mid/n.inc": includes("x.h"),
        "z/main.hlsl": includes("via"), "z/via": includes("../mid/m.hlsli"),
        "z/x.h": includes("../mid/m.hlsli", "../lib/noext"),
        "lib/noext": includes("y"), "z/y": "", "mid/y": "",
    }
    refs, _, loaded = resolve(files, ["mid/m.hlsli", "z/main.hlsl"], hlsl=Hlsl(external_includes=("x.h",)))
    assert loaded == files.keys()
    assert len(refs) == 7 and all(c.kind == "path" for ref in refs for c in ref.candidates)
    leaf, = (ref for ref in refs if ref.source == "lib/noext")
    assert set(endpoints(leaf)) == {("path", "z/y"), ("path", "mid/y")}


def test_reached_header_inherits_profile_in_addition_to_own_seed():
    files = {"src/a.usf": includes("lib.hlsli"), "hdr/lib.hlsli": "#include <x>", "flat/x": "", "hdr/x": ""}
    config = Hlsl(("flat",), search=(Search("src", ("src/**",), ("hdr",)),))
    refs, _, loaded = resolve(files, ["src/a.usf", "hdr/lib.hlsli"], hlsl=config)
    assert loaded == files.keys()
    assert sorted(c.target for ref in refs for c in ref.candidates) == ["flat/x", "hdr/lib.hlsli", "hdr/x"]


@pytest.mark.parametrize("depth,width,states,edges,memberships", [(6, 8, 49, 328, 1008), (8, 5, 41, 180, 740)])
def test_layered_graph_is_polynomial(depth, width, states, edges, memberships):
    files = {}
    children = []
    expected = set()
    for level in reversed(range(depth + 1)):
        paths = [f"d{level}_{i}/f.h" for i in range(width)] if level else ["entry.hlsl"]
        for path in paths:
            files[path] = includes(*children)
            expected.update((path, child) for child in children)
        children = paths
    refs, ctx, loaded = resolve(files, ["entry.hlsl"], hlsl=Hlsl((".",)))
    assert len(loaded) == len(files) == ctx._budget._counts["state"] == states
    assert len(refs) == len(expected) == edges
    assert {(ref.source, c.target) for ref in refs for c in ref.candidates} == expected
    assert ctx._budget._counts["contribution"] == memberships + edges


@pytest.mark.parametrize("kind,limit", [("state", 250_000), ("probe", 20_000_000), ("contribution", 1_000_000)])
def test_budget_charged_before_expansion(kind, limit):
    files = {"a.hlsl": includes("x"), "x": ""}
    ctx = context(files, ["a.hlsl"])
    ctx.charge(kind, limit)
    calls = []

    def load(path):
        calls.append(path)
        return facts("hlsl", files[path])

    with pytest.raises(LayerInputReadError, match=kind + "-cap") as failure:
        list(resolve_includes("hlsl", ctx, ctx.eligible, load))
    assert failure.value.fatal and "x" not in calls
    if kind == "state":
        assert not calls


def test_gd_parent_and_blocked_path():
    files = {
        "game/sub/main.gdshader": includes("../shared/a", "res://sub/other", "nope") + "#include MACRO",
        "game/shared/a": includes("res://sub/main.gdshader"), "game/sub/other": "", "sub/other": "",
    }
    seeds = ["game/sub/main.gdshader"]
    refs, _, loaded = resolve(files, seeds, lang="gdshader", root="game")
    assert loaded == files.keys() - {"sub/other"}
    assert Counter(c.target for ref in refs for c in ref.candidates) == Counter([*loaded, "", ""])
    for name in ("../link/x", "../link/../shared/a", "res://link/x"):
        files[seeds[0]] = includes(name)
        with pytest.raises(LayerInputReadError, match="symlink"):
            resolve(files, seeds, lang="gdshader", root="game", blocked={"game/link": "symlink"})


@pytest.mark.parametrize("name", [
    "../../game/x", "res://sub/../x", "res://../x", "res://", "res:///x", "/tmp/x", "C:/x",
    "x\\y", "user://x", "http://x", "a//b", "dir/",
])
def test_gd_unsafe_operand(name):
    files = {"game/sub/main.gdshader": includes(name), "game/x": ""}
    with pytest.raises(LayerInputReadError, match="unsafe-path"):
        resolve(files, ["game/sub/main.gdshader"], lang="gdshader", root="game")


@pytest.mark.parametrize("lang", ["hlsl", "gdshader"])
def test_unstable_reached_target(lang):
    ctx = context(["a", "x"], ["a"])

    def load(path):
        if path == "x":
            raise LayerInputReadError(path, "changed")
        return facts(lang, includes("x"))

    with pytest.raises(LayerInputReadError, match="changed"):
        list(resolve_includes(lang, ctx, ctx.eligible, load))


def test_multiple_ancestors_do_not_override_exact_importer_or_angle():
    files = {
        "one/a.hlsl": includes("bridge"), "two/b.hlsl": includes("bridge"),
        "lib/bridge": includes("local", "shared") + "#include <shared>\n",
        "one/local": "", "lib/local": "", "two/local": "",
        "one/shared": "", "two/shared": "", "root/shared": "",
    }
    config = Hlsl(("lib", "root"))
    seeds = ["one/a.hlsl", "two/b.hlsl"]
    refs, _, _ = resolve(files, seeds, hlsl=config)
    local, union, angle = [ref for ref in refs if ref.source == "lib/bridge"]
    assert endpoints(local) == [("path", "lib/local")]
    assert endpoints(union) == [("path", path) for path in ("one/shared", "root/shared", "two/shared")]
    assert endpoints(angle) == [("path", "root/shared")]
    del files["two/shared"]
    with pytest.raises(LayerInputReadError, match="symlink"):
        resolve(files, seeds, hlsl=config, blocked={"two/shared": "symlink"})


def test_directory_probes_are_shared_across_sites_and_profiles(monkeypatch):
    calls = Counter()
    lookup = EngineContext.lookup

    def count(ctx, base, name, **options):
        calls[base, name] += 1
        return lookup(ctx, base, name, **options)

    monkeypatch.setattr(EngineContext, "lookup", count)
    profiles = tuple(Search(name, ("app/**",), ("inc",)) for name in ("a", "b"))
    files = {"app/a.hlsl": includes("x", "x"), "app/b.hlsl": includes("x"), "inc/x": ""}
    refs, _, _ = resolve(files, ["app/a.hlsl", "app/b.hlsl"], hlsl=Hlsl(search=profiles))
    assert len(refs) == 6
    assert calls["app", "x"] == calls["inc", "x"] == 1


def test_candidate_limit_across_profiles_and_folded_hits():
    spellings = ["".join("a" if bit == "0" else "A" for bit in f"{i:09b}") for i in range(1, 257)]
    files = {"app/a.hlsl": "#include <aaaaaaaaa>"}
    files.update({"one/" + name: "" for name in spellings})
    profiles = (Search("a", ("app/**",), ("one",)), Search("b", ("app/**",), ("two",)))
    refs, _, loaded = resolve(files, ["app/a.hlsl"], hlsl=Hlsl(search=profiles[:1]))
    assert len(refs[0].candidates) == 256 and loaded == files.keys()
    files["two/aaaaaaaaa"] = ""
    with pytest.raises(LayerInputReadError, match="candidate-cap") as failure:
        resolve(files, ["app/a.hlsl"], hlsl=Hlsl(search=profiles))
    assert failure.value.fatal


@pytest.mark.parametrize("lang", ["hlsl", "gdshader"])
def test_malformed_required_header_fails_integrity(lang):
    files = {"app/main": includes("bad"), "app/bad": '#include "oops'}
    with pytest.raises(LayerInputReadError) as failure:
        resolve(files, ["app/main"], lang=lang)
    assert failure.value.path == "app/bad" and not failure.value.fatal


@pytest.mark.parametrize("lang", ["hlsl", "gdshader"])
def test_self_include_and_long_chain_are_iterative(lang):
    files = {str(i): includes(str(i + 1)) for i in range(1100)}
    files["1100"] = includes("1100")
    refs, ctx, loaded = resolve(files, ["0"], lang=lang)
    assert len(refs) == len(files) == ctx._budget._counts["state"]
    assert loaded == files.keys()
