"""S2 physical debt, search provenance, and the explicit-to-orphan closure boundary."""

from collections import Counter
from dataclasses import replace

import pytest

from goodfence import layers as layer_module
from goodfence.config import GoodfenceConfig
from goodfence.config_values import CppLayerConfig, CppSearch
from goodfence.langs import _cpp_resolve as resolver, cpp
from goodfence.langs.registry import scan_files
from goodfence.layer_config import LAYER_RULE_UNRESOLVED, compact_json
from goodfence.layers import LayerCollector, LayerInputReadError, evaluate_layers
from goodfence.model import BlobFacts, LayerCandidate, LayerKey, LayerRef, LayerRule, LayerSite


RULE = LayerRule("boundary", ("cpp",), ("public/**",), ("bad/**",), (), (), False, "Keep private.", True)
A, B = "bad/a", "bad/b"


def measure(files, cfg, rule=RULE):
    options = GoodfenceConfig(languages=("cpp",), cpp=cfg, layer_rules=(rule,))
    result = scan_files(files, config=options).layers
    assert result.status == "complete", result.input_errors
    return result


def shared(row, independent):
    # The '.' entry slot consumes all in-tree evidence on a terminal successor.
    # A profile without it still sees union-root evidence on its own miss.
    source = "public/shared.h" if independent else "public/shared"
    mixed = row == "mixed"
    form = "cpp-include" if mixed else "cpp-include-next"
    files = {source: f"#{form.removeprefix('cpp-').replace('-', '_')} <x.h>"}
    roots, profiles = (), []
    for n, root in enumerate({
        "split": ("desktop", B), "external": (None, B), "forbidden": (A, B),
        "unknown": ("unknown", B, "desktop"), "permitted": ("desktop", "client"),
        "mixed": ("desktop",),
    }[row]):
        importer = f"start{n}.cc"
        if independent:
            selectors = (source,)
        else:
            selectors = (importer,)
            files[importer] = f"#include <{source}>" if root != "unknown" else "#include <shared>"
        chain = ("public",) if root == "unknown" else (".",)
        if root not in (None, "unknown"):
            files[root + "/x.h"] = ""
            chain += (root,)
        profiles.append(CppSearch(f"p{n}", selectors, chain, entry_root=chain[0]))
    if mixed:
        roots = (".", A, B, "client")
        files["flat.cc"] = f"#include <{source}>"
        files.update({root + "/x.h": "" for root in roots[1:]})
    cfg = CppLayerConfig(roots, search=tuple(profiles))
    layers = measure(files, cfg)
    assert layers == measure(dict(reversed(files.items())), replace(cfg, search=cfg.search[::-1]))
    debt = LayerKey("boundary", "cpp", source, "unresolved", compact_json((form, "<x.h>")))
    return layers, debt


@pytest.mark.parametrize("independent", [True, False], ids=["seed", "bridge"])
@pytest.mark.parametrize("row,forbidden,uncertain", [
    ("split", (B,), False), ("external", (B,), False), ("forbidden", (A, B), False),
    ("unknown", (B,), True), ("permitted", (), False), ("mixed", (A, B), True),
])
def test_forbidden_survives_unresolved_debt(independent, row, forbidden, uncertain):
    layers, debt = shared(row, independent)
    paths = {replace(debt, kind="path", target=root + "/x.h") for root in forbidden}
    assert layers.edges == paths | ({debt} if uncertain else set())
    report, = layers.rule_reports
    assert (report.reference_count, report.unresolved_reference_count) == (1, int(uncertain))
    assert all(len(record.sites) == 1 for record in report.edges)
    waiver = {"id": "one", "rule": LAYER_RULE_UNRESOLVED, "symbol": debt.canonical_json(),
              "reason": "defer unknown", "expires": "2027-01-01"}
    for baseline, waivers in (([], []), ([debt], []), ([], [waiver])):
        findings = evaluate_layers(layers, frozenset(baseline), waivers=waivers,
                                   include_policy_state=False, as_of="2026-12-12")
        expected = paths if baseline or waivers else layers.edges
        assert {f.symbol for f in findings} == {key.canonical_json() for key in expected}
    if row in {"split", "external", "unknown"}:
        evidence = layers.edge_records[next(iter(paths))].evidence
        assert "p1 slot 0" in evidence and "p0" not in evidence
    if row == "mixed":
        assert all("FLAT" in record.evidence and "p0" not in record.evidence for record in report.edges)


def test_same_group_partial_unknown_and_excluded_owners():
    path = "public/one.h"
    site = LayerSite(path, 4, 10, "cpp-include", "concrete")
    owner = LayerCandidate("path", "bad/a", "path", "bad/a")
    ref = LayerRef("cpp", path, site, "X", (owner,), cpp_context=("profile", 2))
    other = replace(ref, site=replace(site, line=2, provenance="other"))
    for alternatives in ((), (LayerCandidate("unknown", "", "external", ""),),
                         (LayerCandidate("path", "ok/b", "path", "ok/b"),)):
        def collect(refs):
            sink = LayerCollector((RULE,), excluded_paths=("bad/a",))
            for item in refs:
                sink.record(item)
            return sink.finish()

        refs = [ref, ref, replace(other, candidates=alternatives)]
        layers = collect(refs)
        assert layers == collect(refs[::-1])
        assert {key.kind for key in layers.edges} == {"path", "unresolved"}
        report, = layers.rule_reports
        assert ("excluded_path", "bad/a") in report.owners_seen
        assert all(record.evidence.count("concrete") == 1 for record in report.edges)
        assert all(record.sites[0].line == 2 for record in report.edges)


def test_legacy_mixed_still_disjunctive():
    files = {"public/a.cc": "#include <x.h>", "ok/x.h": "", "bad/x.h": ""}
    cfg = CppLayerConfig(("ok", "bad"))
    assert [k.kind for k in measure(files, cfg).edges] == ["unresolved"]
    search = replace(cfg, search=(CppSearch("unused", ("none",), ()),))
    assert {k.kind for k in measure(files, search).edges} == {"unresolved", "path"}


class Capture:
    def __init__(self):
        self.refs = []
        self.sources = []
        self.errors = []
        self.notices = []

    def record(self, ref):
        self.refs.append(ref)

    def note_source(self, lang, path):
        self.sources.append(path)

    def record_error(self, error):
        self.errors.append(error)

    def note_notice(self, notice):
        self.notices.append(notice)


def inputs(files, excluded=(), blocked=None):
    return dict(paths=frozenset(files), eligible=frozenset(files) - frozenset(excluded), blocked=blocked or {},
                read=lambda batch: ((p, files[p]) for p in batch))


def capture(files, cfg, excluded=(), blocked=None, *, extracted=None, rules=(RULE,)):
    sink = Capture()
    resolver.scan_cpp_layers(cfg, rules, sink, **inputs(files, excluded, blocked),
                             raw_blobs={}, extracted={} if extracted is None else extracted)
    return sink


def test_unreal_db_reached_header_no_flat_seed():
    files = {"main.cpp": "#include <shared.h>", "public/shared.h": "#include <private.h>",
             "desktop/private.h": "", "bad/private.h": "", "public/orphan.h": "#include <private.h>"}
    cfg = CppLayerConfig(("bad",), search=(CppSearch("desktop", ("main.cpp",), ("public", "desktop")),))
    reached = resolver.cpp_profile_closure(cfg, (RULE,), **inputs(files))
    assert reached == {"main.cpp", "public/shared.h", "desktop/private.h"}
    assert measure(files, cfg).edges == {LayerKey("boundary", "cpp", "public/orphan.h", "path", "bad/private.h")}
    files["another.cpp"] = '#include "public/shared.h"'
    assert resolver.cpp_profile_closure(cfg, (RULE,), **inputs(files)) == reached
    assert {k.source for k in measure(files, cfg).edges} == {"public/orphan.h", "public/shared.h"}
    replay = capture(files, cfg)
    assert [r.cpp_context for r in replay.refs if r.source == "public/shared.h"] == [("desktop", 0), ("FLAT", None)]
    assert Counter(replay.sources) == Counter(files.keys())


@pytest.mark.parametrize("ext", ".C .cc .CPP .cxx .C++ .cppm .ixx .ccm .cxxm .mpp .mxx .hpp .inl .def".split())
def test_included_tu_still_compiles_independently(ext):
    path = "other" + ext
    files = {"main.c": f'#include "{path}"', path: "#include MACRO"}
    cfg = CppLayerConfig((), search=(CppSearch("only", ("main.c",), ()),))
    contexts = [r.cpp_context for r in capture(files, cfg).refs if r.source == path]
    assert contexts == ([("only", None)] if ext in {".hpp", ".inl", ".def"} else [("only", None), ("FLAT", None)])


def test_sorted_frontiers_cycles_slot_origins_and_slim_replay(monkeypatch):
    files = {"a.cc": "#include <wrap.h>\n#include <wrap.h>", "r/wrap.h": '#include "hop"',
             "r/hop": '#include "wrap.h"\n#include <end>', "r/end": "", "z.c": '#include "r/hop"'}
    cfg = CppLayerConfig(("r",), search=tuple(CppSearch(k, ("r/wrap.h", "a.cc"), ("r",)) for k in ("z", "a")))
    calls, reads = [], []
    original = resolver.cpp_facts

    def facts(path, *args):
        calls.append(path)
        return original(path, *args)

    monkeypatch.setattr(resolver, "cpp_facts", facts)

    class Slim(BlobFacts):
        def __bool__(self):
            raise AssertionError("must use membership")

    extracted = {"r/end": Slim(0, 0, False, (), (), (), (), (), ())}
    sink = Capture()
    kwargs = inputs(files, ("r/hop", "r/end"))

    def read(paths):
        for path in paths:
            reads.append(path)
            yield path, files[path]

    resolver.scan_cpp_layers(cfg, (RULE,), sink, **(kwargs | {"read": read}), raw_blobs={}, extracted=extracted)
    assert calls == reads == ["a.cc", "r/wrap.h", "r/hop", "z.c"]
    assert sink.sources == ["a.cc", "r/wrap.h", "r/hop", "r/end", "z.c"]
    assert [(ref.source, ref.cpp_context) for ref in sink.refs[:6]] == [
        ("a.cc", ("a", None)), ("a.cc", ("a", None)), ("a.cc", ("z", None)), ("a.cc", ("z", None)),
        ("r/wrap.h", ("a", None)), ("r/wrap.h", ("z", None)),
    ]
    assert [r.cpp_context for r in sink.refs if r.source == "r/hop" and r.site.line == 1] == [
        ("a", None), ("z", None), ("a", 0), ("z", 0), ("FLAT", None),
    ]


def test_closure_scoped_errors_and_unused_roots():
    files = {"a.h": "/*", "entry.cc": '#include "middle"'}
    profile = CppSearch("p", ("*.cc", "a.h"), ())
    cfg = CppLayerConfig((), search=(profile,))
    # The profile explicitly selects a.h even when it is no longer a bridge.
    for middle in ('#include "a.h"', ""):
        files["middle"] = middle
        with pytest.raises(LayerInputReadError, match="cpp-unterminated-comment"):
            resolver.cpp_profile_closure(cfg, (RULE,), **inputs(files))
    assert resolver.cpp_profile_closure(cfg, (RULE,), **inputs(files | {"a.h": ""})) == set(files)
    target = replace(RULE, id="target", to_globs=("a.h",))
    assert [e.rule_id for e in capture(files, cfg, rules=(RULE, target)).errors] == [target.id]
    for blocked, cause in (({}, "cpp-missing-root"), ({"dir": "gitlink"}, "gitlink")):
        extra = CppSearch("unused", ("absent",), (), system_roots=("dir/inc",))
        with pytest.raises(LayerInputReadError, match=cause):
            resolver.cpp_profile_closure(replace(cfg, search=(extra,)), (RULE,), **inputs(files, blocked=blocked))


@pytest.mark.parametrize("start,wrapper,local,expected", [
    ("<bar.h>", "compat/bar.h", "foo.h", "inc/foo.h"),
    ("<bar.h>", "compat/bar.h", "../other/foo.h", "inc/foo.h"),
    ('"foo.h"', "q1/foo.h", None, "q2/foo.h"),
    ("<foo.h>", "compat/foo.h", None, "inc/foo.h"),
    ("<foo.h>", "compat/foo.h", None, "system/foo.h"),
])
def test_successor_against_clang(start, wrapper, local, expected):
    """Clang 21.1.8 -E -P -nostdinc -iquote q1 -iquote q2 -Icompat -Iinc -isystem system."""
    quote = ("q1", "q2")
    include = ("compat", "inc")
    profile = CppSearch("p", ("main.cc",), include, quote, ("system",))
    files = {"main.cc": f"#include {start}", "q1/foo.h": "int x = 1;", "q2/foo.h": "int x = 2;",
             "compat/foo.h": "int x = 3;", "inc/foo.h": "int x = 4;", "system/foo.h": "int x = 5;"}
    if expected.startswith("system"):
        del files["inc/foo.h"]
        files["inc/empty"] = ""
    successor = "#include_next <foo.h>"
    files[wrapper] = successor
    if local:
        files[wrapper] = f'#include "{local}"'
        files["other/foo.h" if local.startswith("..") else "compat/foo.h"] = successor
    cfg = CppLayerConfig((), search=(profile,))
    refs = capture(files, cfg).refs
    ref, = [r for r in refs if r.site.form == "cpp-include-next" and r.cpp_context[0] == "p"]
    assert ref.cpp_context == ("p", 0 if wrapper.startswith("q1") else 2)
    assert [c.target for c in ref.candidates] == [expected]
    assert "slot 4" in ref.site.provenance


def test_mixed_entry_component_containment_and_local_unknown():
    files = {"a.cc": '#include "compat/bar.h"', "compat/bar.h": '#include_next "bar.h"',
             "compat2/bar.h": "#include_next <bar.h>", "later/bar.h": "", "other.h": "#include_next <bar.h>"}
    cfg = CppLayerConfig(("later",), search=(CppSearch("p", ("a.cc", "compat*/**"), ("compat", "later"),
                                                       entry_root="compat"),))
    refs = capture(files, cfg).refs
    assert [(ref.source, ref.cpp_context, ref.candidates[0].kind) for ref in refs] == [
        ("a.cc", ("p", None), "path"), ("compat/bar.h", ("p", 0), "path"),
        ("compat2/bar.h", ("p", None), "unresolved"), ("compat/bar.h", ("p", None), "unresolved"),
        ("other.h", ("FLAT", None), "unresolved"),
    ]


@pytest.mark.parametrize("name", ["sys/queue.h", "foo.h", "string.h"])
def test_self_shadow_and_next_surviving_witness(name):
    source = "compat/" + name
    files = {source: f"#include_next <{name}>", "compat/nested/" + name: ""}
    cfg = CppLayerConfig(("compat/nested",), search=(CppSearch("p", (source,), ("compat",), entry_root="compat"),))
    sink = capture(files, cfg)
    assert sink.refs[0].candidates[0].kind == "external"
    assert not sink.notices
    files["z/" + name] = ""
    sink = capture(files, cfg)
    ref, = sink.refs
    if name == "string.h":
        assert ref.candidates[0].kind == "external"
        note, = sink.notices
        assert "z/string.h" in note and "compat" not in note
    else:
        assert ref.candidates[0].kind == "unresolved"
        assert "suffix evidence" in ref.site.provenance and "z/" + name in ref.site.provenance
    cfg = replace(cfg, include_roots=("compat/nested", "z"))
    ref, = capture(files, cfg).refs
    assert "cpp-root-evidence" in ref.site.provenance and "z/" + name in ref.site.provenance
    cfg = replace(cfg, search=(replace(cfg.search[0], include_roots=("compat", "compat/nested")),))
    ref, = capture(files, cfg).refs
    assert [c.target for c in ref.candidates] == ["compat/nested/" + name]


def test_importer_outside_consumed_root_and_no_local_retry():
    files = {"compat/start.h": '#include "../other/tail.h"', "other/tail.h": '#include_next <tail.h>\n'
             '#include_next "bare"\n#include_next <gen.h>', "other/bare": "", "compat/gen.h": ""}
    cfg = CppLayerConfig((), generated_headers=("gen.h",),
                         search=(CppSearch("p", ("compat/start.h",), ("compat",), entry_root="compat"),))
    _, tail, bare, gen = capture(files, cfg).refs
    assert tail.candidates[0].kind == "external"
    assert bare.site.provenance == "quoted header miss"
    assert "tracked takeover" in gen.site.provenance


@pytest.mark.parametrize("operand,options,extra,kind,reason", [
    ("<vector>", {"internal_headers": ("vector",)}, ("flat/vector",), "unresolved", "internal"),
    ("<G.h>", {"generated_headers": ("G.h",)}, ("flat/G.h",), "unresolved", "takeover"),
    ("<config.h>", {"external_headers": ("config.h",)}, ("flat/config.h",), "unresolved", "cpp-root-evidence"),
    ("<vector>", {}, ("flat/vector",), "unresolved", "cpp-root-evidence"),
    ("<sub/G.h>", {"generated_headers": ("sub/G.h",)}, (), "external", "explicit-generated"),
    ('"Foo.generated.h"', {"uht_generated_headers": True}, (), "external", "UHT"),
    ("<Foo.generated.h>", {"uht_generated_headers": True}, (), "unresolved", "invalid UHT"),
    ('"sdk/a.h"', {"external_headers": ("sdk/**",)}, ("else/sdk/a.h",), "external", "declared"),
    ("<string.h>", {}, ("else/string.h",), "external", "standard"),
    ("<config.h>", {}, ("else/config.h",), "unresolved", "suffix evidence"),
    ("<dir/noext>", {}, ("else/dir/noext",), "unresolved", "suffix evidence"),
    ("<config.CPP>", {}, ("else/config.CPP",), "external", "angle"),
    ("<config.H++>", {}, ("else/config.H++",), "unresolved", "suffix evidence"),
    ("<config.h>", {}, ("third_party/zlib/config.h",), "external", "angle"),
    ('"other"', {}, (), "unresolved", "quoted"),
    ("<other>", {}, (), "external", "angle"),
    ("<./other>", {}, (), "unresolved", "noncanonical"),
    ("<end>", {"generated_headers": ("end",)}, ("win/end",), "path", "owner"),
])
def test_miss_precedence(operand, options, extra, kind, reason):
    files = {"Foo.h": f"#include {operand}", "win/keep": "", "flat/keep": "", **dict.fromkeys(extra, "")}
    cfg = CppLayerConfig(("flat",), **options, search=(CppSearch("p", ("Foo.h",), ("win",)),))
    sink = capture(files, cfg, excluded=[p for p in extra if p.startswith(("third_party/", "flat/"))])
    ref, = sink.refs
    assert ref.candidates[0].kind == kind
    assert reason in ref.site.provenance


@pytest.mark.parametrize("path,operand", [
    ("Foo.cpp", '#include "Foo.generated.h"'), ("Foo.hpp", '#include "Foo.generated.h"'),
    ("Foo.h", '#include "foo.generated.h"'), ("Foo.h", "#include <Foo.generated.h>"),
    ("Foo.h", '#include "sub/Foo.generated.h"'), ("Foo.h", '#import "Foo.generated.h"'),
    ("Foo.h", 'import "Foo.generated.h";'), ("Foo.h", '#include_next "Foo.generated.h"'),
    ("Foo.h", "#include HWY_TARGET_INCLUDE"), ("Foo.h", '#embed "Foo.generated.h"'),
    ("Foo.h", '#include ".generated.h"'),
])
def test_invalid_uht_claims(path, operand):
    cfg = CppLayerConfig((), uht_generated_headers=True, search=(CppSearch("ue", (path,), (".",), entry_root="."),))
    ref, = capture({path: operand}, cfg).refs
    assert ref.candidates[0].kind == "unresolved"
    if "HWY" in operand:
        assert "literal" in ref.site.provenance and ref.raw_operand == "HWY_TARGET_INCLUDE"


@pytest.mark.parametrize("profiled", [True, False])
@pytest.mark.parametrize("explicit", [True, False])
def test_generated_veto_and_external_rules(profiled, explicit):
    name = "Foo.generated.h"
    path = "public/Foo.h"
    profiles = (CppSearch("ue", ("public/**",), ()),) if profiled else ()
    cfg = CppLayerConfig((), generated_headers=(name,) if explicit else (),
                         uht_generated_headers=not explicit, search=profiles)
    rule = replace(RULE, to_globs=(), to_external=(name,))
    files = {path: f'#include "{name}"'}
    assert measure(files, cfg, rule).edges == {LayerKey("boundary", "cpp", path, "external", name)}
    for witness in (name, "third_party/zlib/" + name, "vendor/" + name, "out/gen/" + name):
        ref, = capture(files | {witness: ""}, cfg, excluded=(witness,)).refs
        assert ref.candidates[0].kind == "unresolved"
        assert witness in ref.site.provenance
    sink = capture(files, cfg, blocked={"blocked/" + name: "symlink"})
    assert sink.refs[0].candidates[0].kind == "unresolved"
    assert [e.cause for e in sink.errors] == ["symlink"]


def test_flat_miss_union_proof_order_and_blocked_shadow():
    files = {"main.cc": "#include <x.h>", "z/x.h": "", "a/x.h": "", "q/x.h": ""}
    profiles = (CppSearch("z", ("unused",), ("z",)), CppSearch("a", ("unused",), ("a",), ("q",)))
    cfg = CppLayerConfig((), search=profiles)
    ref, = capture(files, cfg, excluded=("q/x.h",)).refs
    assert ref.cpp_context == ("FLAT", None)
    assert "cpp-root-evidence" in ref.site.provenance and "q/x.h" in ref.site.provenance
    files["a/other"] = ""
    del files["a/x.h"]
    for selector in ("unused", "main.cc"):
        search = (CppSearch("test", (selector,), ("a", "z") if selector == "unused" else ("z", "a")),)
        sink = capture(files, replace(cfg, search=search), blocked={"a/x.h": "symlink"})
        assert [e.cause for e in sink.errors] == ["symlink"]


def test_frozen_limits():
    assert resolver._MAX_STATES == 250_000
    assert resolver._MAX_CONTRIBUTIONS == layer_module._MAX_EDGE_SITES == 1_000_000
    assert resolver._MAX_CANDIDATES == layer_module._MAX_CANDIDATES == 256
    assert resolver._MAX_PROBES == 20_000_000


def budget_case():
    files = {"public/a.cc": "#include <x.h>\n#include <x.h>", "bad/x.h": "", "shadow/x.h": ""}
    cfg = CppLayerConfig((), search=(
        CppSearch("b", ("public/**", "public/a.cc"), ("bad", "shadow")),
        CppSearch("a", ("public/a.cc", "unused.cc"), ("shadow", "bad")),
    ))
    return files, cfg


def replay(files, cfg, sink, warm=False):
    extracted = {path: cpp.cpp_facts(path, source, None) for path, source in files.items()} if warm else {}
    resolver.scan_cpp_layers(cfg, (RULE,), sink, **inputs(files), raw_blobs={}, extracted=extracted)
    return sink.finish()


@pytest.mark.parametrize("module,limit,boundary,cause,path", [
    (resolver, "_MAX_STATES", 4, "cpp-context-cap", "bad/x.h"),
    (resolver, "_MAX_CONTRIBUTIONS", 4, "cpp-context-cap", "public/a.cc"),
    (resolver, "_MAX_CANDIDATES", 2, "cpp-site-cap", "public/a.cc"),
    (layer_module, "_MAX_CANDIDATES", 2, "cpp-site-cap", "public/a.cc"),
    (layer_module, "_MAX_EDGE_SITES", 2, "cpp-site-cap", "public/a.cc"),
    (resolver, "_MAX_PROBES", 62, "cpp-probe-cap", "bad/x.h"),
])
def test_last_allowed_and_first_rejected(monkeypatch, module, limit, boundary, cause, path):
    files, cfg = budget_case()
    for warm in (False, True):
        for _ in range(2):
            monkeypatch.setattr(module, limit, boundary)
            layers = replay(files, cfg, LayerCollector((RULE,), all_repo_paths=files), warm)
            assert len(layers.edges) == 1
            monkeypatch.setattr(module, limit, boundary - 1)
            sink = LayerCollector((RULE,), all_repo_paths=files)
            with pytest.raises(LayerInputReadError) as exc:
                replay(files, cfg, sink, warm)
            assert (exc.value.path, exc.value.cause, exc.value.fatal) == (path, cause, True)
            with pytest.raises(LayerInputReadError, match=cause):
                sink.finish()
            files = dict(reversed(files.items()))
            cfg = replace(cfg, search=tuple(replace(p, from_globs=p.from_globs[::-1]) for p in cfg.search[::-1]))


def test_probe_plan_exact_order_warm_and_cold(monkeypatch):
    files, cfg = budget_case()
    a, b, c = "public/a.cc", "bad/x.h", "shadow/x.h"
    # Index, selector buckets, transitions, source checks, two replays per profile,
    # bridge sources, per-rule destination checks, then selector coverage.
    expected = [b]*3 + [a]*3 + [c]*3 + [b]*2 + [a]*6 + [c]*2 + [a]*2
    expected += [a, "shadow", "shadow", "bad", "bad", a, c]*2
    expected += [a, "bad", "bad", "shadow", "shadow", a, b]*2
    expected += [b, c] + [c, b, b]*2 + [b, a, a, b, b]
    original = resolver._Probes.charge
    charges = []

    def charge(self, path):
        charges.append(path)
        original(self, path)

    monkeypatch.setattr(resolver._Probes, "charge", charge)
    cold = replay(files, cfg, LayerCollector((RULE,), all_repo_paths=files))
    assert charges == expected
    charges.clear()
    warm = replay(files, replace(cfg, search=cfg.search[::-1]), LayerCollector((RULE,), all_repo_paths=files), True)
    assert charges == expected and warm == cold


def test_selectors_skip_literal_misses_in_canonical_order(monkeypatch):
    selectors = resolver._Selectors([
        ("z", ("else/*.h", "a/??", "a/x.h", "*.h", "a/*.h")),
        ("b", ("a/x.h", "zzz", "**/x.h")), ("c", ("else/**", "other.h")),
    ])
    charges, tested = [], []
    original = resolver.matches_any_glob

    def match(path, field):
        tested.extend(field)
        return original(path, field)

    monkeypatch.setattr(resolver, "matches_any_glob", match)
    assert list(selectors.matching("a/x.h", charges.append)) == ["b", "z"]
    assert tested == ["**/x.h", "*.h", "a/*.h"]
    assert len(charges) == 2 + len(tested)


def test_legacy_probe_cost_unchanged(monkeypatch):
    files = {"public/a.cc": "#include <sys/q>", "other/sys/q": "", "inc/keep": ""}
    # Four new directories, seven indexed suffix components, one failed
    # component in the flat root and two components for the witness.
    monkeypatch.setattr(resolver, "_MAX_PROBES", 14)
    cfg = CppLayerConfig(("inc",))
    assert {key.kind for key in measure(files, cfg).edges} == {"unresolved"}
    monkeypatch.setattr(resolver, "_MAX_PROBES", 13)
    with pytest.raises(LayerInputReadError, match="cpp-probe-cap"):
        measure(files, cfg)


def test_real_candidate_boundary_unknown_and_duplicates():
    source = "public/main.cc"
    ref = LayerRef("cpp", source, LayerSite(source, 1, 0, "cpp-include", ""), "<x>", (),
                   cpp_context=("empty", None))
    sink = LayerCollector((RULE,))
    sink.record(ref)
    sink.record(ref)
    for i in range(256):
        path = f"bad/{i}"
        candidate = LayerCandidate("path", path, "path", path)
        item = replace(ref, cpp_context=(f"p{i}", None), candidates=(candidate,) * 257)
        if i == 255:
            with pytest.raises(LayerInputReadError, match="cpp-site-cap"):
                sink.record(item)
        else:
            sink.record(item)
    with pytest.raises(LayerInputReadError, match="cpp-site-cap"):
        sink.finish()


def test_key_site_dedup_and_examples(monkeypatch):
    monkeypatch.setattr(layer_module, "_MAX_EDGE_SITES", 1)
    path = "public/main.cc"
    owner = LayerCandidate("path", "bad/one", "path", "bad/one")
    site = LayerSite(path, 1, 0, "cpp-include", "winner")
    refs = [LayerRef("cpp", path, site, "<x>", (owner,), cpp_context=("profile", i)) for i in range(11)]
    sink = LayerCollector((RULE,))
    for ref in reversed(refs):
        sink.record(ref)
        sink.record(ref)
    sink.record(replace(refs[0], raw_operand="<other>", site=replace(site, line=2)))
    report, = sink.finish().rule_reports
    assert report.reference_count == 2
    edge, = report.edges
    assert edge.sites == (site,)
    assert edge.evidence.count("profile slot") == 8 and "3 omitted" in edge.evidence
    assert "slot 8" not in edge.evidence


def test_shadows_are_ordered_examples_only(monkeypatch):
    monkeypatch.setattr(resolver, "_MAX_CANDIDATES", 1)
    roots = tuple(f"bad/{i:02d}" for i in reversed(range(12)))
    files = {root + "/x": "/*" for root in roots}
    files["public/main.cpp"] = "#include <x>"
    files["bad/11/x"] = ""
    cfg = CppLayerConfig((), search=(CppSearch("p", ("public/**",), roots),))
    result = measure(files, cfg)
    edge, = result.edge_records.values()
    assert edge.key.target == "bad/11/x"
    assert "4 omitted" in edge.evidence and "bad/03/x" not in edge.evidence
    assert edge.evidence.index("bad/11/x") < edge.evidence.index("bad/10/x") < edge.evidence.index("bad/04/x")
    assert result.rule_reports[0].owners_seen == (("path", "bad/11/x"),)


def test_search_seed_exclusion_exception_and_bridge():
    profile = CppSearch("p", ("public/**",), ())
    cfg = CppLayerConfig((), search=(profile,))
    files = {"public/vendor/a.h": "#include MACRO", "public/vendor/b.h": "#include MACRO"}
    rule = replace(RULE, except_from=("**/b.h",))
    sink = capture(files, cfg, excluded=files, rules=(rule,))
    assert sink.sources == ["public/vendor/a.h"]
    files["public/vendor/a.h"] = '#include "b.h"'
    sink = capture(files, cfg, excluded=files, rules=(rule,))
    assert sink.sources == ["public/vendor/a.h", "public/vendor/b.h"]
    assert sink.refs[1].cpp_context == ("p", None)


def test_example_budget_is_shared_across_shadow_lists():
    roots = tuple(f"bad/{i}" for i in range(6))
    files = {"public/main.cpp": "#include <x>", **{root + "/x": "" for root in roots}}
    cfg = CppLayerConfig((), search=tuple(CppSearch(key, ("public/**",), roots) for key in ("b", "a")))
    record, = measure(files, cfg).edge_records.values()
    assert record.evidence.count("a slot None") == 6
    assert record.evidence.count("b slot None") == 2
    assert "4 omitted" in record.evidence
    assert type(record.sites[0].provenance) is str


def test_root_wins_and_standard_shadow_notices_filter_before_dedup():
    files = {"compat/string.h": "#include_next <string.h>\n#include_next <string.h>", "else/string.h": ""}
    profiles = (CppSearch("one", ("compat/**",), ("compat",), entry_root="compat"),
                CppSearch("two", ("compat/**",), (".",), entry_root="."))
    layers = measure(files, CppLayerConfig((), search=profiles))
    notice, = layers.notices
    assert "else/string.h" in notice and "compat/string.h" not in notice
    cfg = CppLayerConfig(("else",), search=profiles)
    sink = capture(files, cfg)
    assert not sink.notices
    assert [ref.candidates[0].kind for ref in sink.refs] == ["unresolved"] * 2 + ["external"] * 2


def test_duplicate_suppliers_and_profile_reached_invalid_excluded_bridge():
    files = {"src/main.cpp": '#include <x.h>\n#include "../bad/x.h"', "bad/x.h": '#include_next <x.h>',
             "last/x.h": '#include "glue"', "last/glue": b"\xff"}
    cfg = CppLayerConfig((), search=(CppSearch("p", ("src/**",), ("bad", "last")),))
    sink = capture(files, cfg, excluded=("last/glue",))
    assert [r.cpp_context for r in sink.refs if r.source == "bad/x.h"] == [("p", None), ("p", 0)]
    assert [(e.input_path, e.cause) for e in sink.errors] == [("last/glue", "invalid-utf8")]
    with pytest.raises(LayerInputReadError, match="invalid-utf8"):
        resolver.cpp_profile_closure(cfg, (RULE,), **inputs(files, ("last/glue",)))
