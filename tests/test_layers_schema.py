"""Layer policy grammar, exact identities, and baseline persistence."""

from __future__ import annotations

import itertools
import json
import tomllib
from dataclasses import replace

import pytest

from goodfence.baseline import format_baseline_toml, migrate_baseline_text, parse_baseline_toml
from goodfence.config import format_config, matches_any_glob, parse_config
from goodfence.layer_config import (
    LAYER_SUPPORTED_LANGS,
    derived_protected_globs,
    format_layer_edges,
    parse_layer_edges,
    parse_layer_rules,
    selector_covers,
    selectors_subset,
    validate_layer_bundle,
)
from goodfence.model import CloneFamily, LayerKey

HEADER = 'schema = 1\ndetector = "goodfence/1"\n'
FIELDS = ("rule", "lang", "source", "kind", "target")
PATH = LayerKey("boundary", "python", "src/[legacy].py", "path", "private/[api].py")
EXTERNAL = LayerKey("registry", "rust", "Cargo.toml", "external", "a-b_c")
UNRESOLVED = LayerKey("boundary", "python", PATH.source, "unresolved", '["py-import",".maybe"]')


def table(**changes):
    row = {"id": "boundary", "langs": ["python"], "from": ["src/**"], "to": ["private/**"], "reason": "Keep modules independent."}
    return {"forbid": [row | changes]}


def rules(**changes):
    return parse_layer_rules(table(**changes), LAYER_SUPPORTED_LANGS)


def row(key):
    return dict(zip(FIELDS, key.as_tuple()))


def test_config_round_trip_uses_canonical_rule_and_list_order():
    text = """
languages = ["ts", "rs", "py"]
protected_globs = ["ops/**"]

[[layers.forbid]]
id = "registry"
langs = ["rust"]
from = ["tools/**", "Cargo.toml"]
to_external = ["b-c", "a_b"]
dev = false
reason = "Avoid cross-package dependencies."

[[layers.forbid]]
id = "boundary"
langs = ["python", "jsts"]
from = ["src/**"]
to = ["private/**"]
except_from = ["src/legacy.py", "src/internal/**"]
waivable = true
reason = "Keep modules independent."
"""
    cfg, err = parse_config(text)
    assert err is None
    boundary, registry = cfg.layer_rules
    assert boundary.langs == ("jsts", "python")
    assert boundary.waivable and boundary.dev
    assert registry.from_globs == ("Cargo.toml", "tools/**")
    assert registry.to_external == ("a_b", "b-c")
    assert not registry.dev
    assert derived_protected_globs(cfg.layer_rules) == ("src/internal/**", "src/legacy.py")
    canonical = format_config(languages=cfg.languages, protected_globs=cfg.protected_globs, layer_rules=cfg.layer_rules)
    assert canonical.count("dev = ") == 1
    assert "waivable = false" not in canonical
    assert canonical.index('id = "boundary"') < canonical.index('id = "registry"')
    reparsed, err = parse_config(canonical)
    assert err is None
    assert reparsed.layer_rules == cfg.layer_rules
    assert reparsed.protected_globs == ("ops/**",)


@pytest.mark.parametrize("text", ["[layers]", "layers = {forbid = []}", "layers = {forbid = [], typo = 1}"])
def test_optional_layer_table(text):
    cfg, err = parse_config(text)
    if "typo" in text:
        assert cfg is None and "typo" in err
    else:
        assert err is None and cfg.layer_rules == ()
        assert "[layers" not in format_config()


@pytest.mark.parametrize("field,value", [
    ("id", "BAD"), ("id", "x" * 65), ("id", "dog\n"), ("langs", []), ("langs", ["py"]),
    ("langs", ["python", "python"]), ("langs", ["mobile"]), ("from", []), ("from", ["a", "a"]),
    ("from", [f"d/{n}" for n in range(257)]), ("from", ["é" * 513]), ("to", []),
    ("except_from", "src/**"), ("dev", True), ("waivable", 1), ("reason", " "), ("reason", "a\rb"),
    ("reason", "a\u202eb"), ("reason", "a\u2028"), ("to_external", ["requests"]), ("form", ["a"]),
])
def test_invalid_rule_fields(field, value):
    with pytest.raises(ValueError, match="exactly one" if field == "to_external" else field):
        rules(**{field: value})


@pytest.mark.parametrize("selector", [
    "", "a/", "a//b", "a/./b", "a/../b", "/a", "C:foo", "C:/foo", "a\\b", "!a",
    "a[1]", "a]", "a/**b", "a/ b", "a /b", "a/\x7f", "a/\u200eb",
])
def test_rejects_invalid_selector_spelling(selector):
    with pytest.raises(ValueError, match="from"):
        rules(**{"from": [selector]})


def test_required_rule_fields_enabled_languages_and_rule_cap():
    base = table()["forbid"][0]
    for field in ("id", "langs", "from", "to", "reason"):
        with pytest.raises(ValueError, match=field):
            parse_layer_rules({"forbid": [{k: v for k, v in base.items() if k != field}]}, LAYER_SUPPORTED_LANGS)
    with pytest.raises(ValueError, match="disabled language"):
        parse_layer_rules(table(), {"rust"})
    with pytest.raises(ValueError, match="duplicate rule ID"):
        parse_layer_rules({"forbid": [base, base]}, LAYER_SUPPORTED_LANGS)
    with pytest.raises(ValueError, match="at most 256 rules"):
        parse_layer_rules({"forbid": [base] * 257}, LAYER_SUPPORTED_LANGS)


@pytest.mark.parametrize("lang,name,valid", [
    ("rust", "Zero_Copy-2", True), ("rust", "pkg/other", False), ("rust", "-bad", False),
    ("python", "_NAME2", True), ("python", "fastapi.routing", False), ("python", "é", False),
    ("jsts", "@scope/pkg.1", True), ("jsts", "react", True), ("jsts", "React", False),
    ("jsts", "react/jsx-runtime", False), ("jsts", "x@latest", False), ("jsts", "*", False),
])
def test_external_spelling_per_language(lang, name, valid):
    rule = table(langs=[lang], to_external=[name])
    del rule["forbid"][0]["to"]
    if valid:
        assert parse_layer_rules(rule, {lang})[0].to_external == (name,)
    else:
        with pytest.raises(ValueError, match=f"invalid {lang} name"):
            parse_layer_rules(rule, {lang})


def test_all_languages_in_one_rule_must_accept_each_external_name():
    rule = table(langs=["rust", "python"], to_external=["a-b"])
    del rule["forbid"][0]["to"]
    with pytest.raises(ValueError, match="invalid python name"):
        parse_layer_rules(rule, {"rust", "python"})


def test_selector_inclusion_distinguishes_file_from_descendant():
    assert not selector_covers("src/secret.py", "src/secret.py/**")
    assert selector_covers("src/secret.py/child", "src/secret.py/**")
    assert selector_covers("src/**/file?.py", "src/**")
    assert selector_covers("src/**/**", "src/**")
    assert selector_covers("src/**", "**")
    assert selector_covers("src/x/file1.py", "src/**/file?.py")
    assert not selector_covers("src/*/item.py", "src/a/**")
    assert not selector_covers("src/**/item.py", "src/*/**")
    assert selectors_subset(("src/**", "private/x.py"), ("private/**", "src/**"))
    assert not selectors_subset(("src/**", "private/x.py"), ("src/**", "private/x.py/**"))


def test_proven_selector_inclusion_implies_real_matcher_inclusion():
    segments = ("src", "a", "f.py", "f?.py", "*", "**")
    selectors = tuple("/".join(parts) for n in (1, 2, 3) for parts in itertools.product(segments, repeat=n))
    sample = ("src", "a", "f.py", "fa.py", "f1.py", "outside")
    paths = tuple("/".join(parts) for n in (1, 2, 3) for parts in itertools.product(sample, repeat=n))
    matched = {selector: {path for path in paths if matches_any_glob(path, (selector,))} for selector in selectors}
    for smaller, larger in itertools.product(selectors, repeat=2):
        if selector_covers(smaller, larger):
            assert matched[smaller] <= matched[larger], (smaller, larger)


def test_exact_key_serialization_round_trip_and_order():
    paths = ["a.py", "src/[a].py", "src/a\"b.py", "src/a*.py", "src/😀.py", "src/é.py"]
    keys = frozenset([*(replace(PATH, target=path) for path in paths), EXTERNAL, UNRESOLVED])
    manifest = format_layer_edges(reversed(sorted(keys)))
    rows = tomllib.loads(manifest)["layer_edge"]
    assert [tuple(entry) for entry in rows] == [FIELDS] * len(keys)
    assert [tuple(entry.values()) for entry in rows] == [key.as_tuple() for key in sorted(keys)]
    assert parse_layer_edges(rows) == keys
    assert format_layer_edges(keys) == manifest
    assert format_layer_edges([]) == ""


@pytest.mark.parametrize("change,match", [
    ({"count": 1}, "count"), ({"ordinal": 0}, "ordinal"), ({"source": "./a.py"}, "source"),
    ({"source": "z/../a.py"}, "source"), ({"source": "a\\b.py"}, "source"),
    ({"source": "D:a.py"}, "source"), ({"source": "a\u202eb.py"}, "source"),
    ({"lang": "mobile"}, "lang"), ({"kind": "name"}, "kind"), ({"target": "/private/x"}, "target"),
    ({"kind": "external", "target": "pkg.sub"}, "target"),
    ({"kind": "unresolved", "target": '["py-import", "a"]'}, "canonical JSON"),
    ({"kind": "unresolved", "target": '["rust-use","a"]'}, "target"),
    ({"kind": "unresolved", "target": '["py-load","a"]'}, "JSON"),
    ({"rule": "Boundary"}, "rule"), ({"target": 1}, "target"),
])
def test_bad_edge_rejected_at_baseline_load(change, match):
    doc = HEADER + "\n[[layer_edge]]\n" + "\n".join(f"{key} = {json.dumps(val)}" for key, val in (row(PATH) | change).items())
    parsed, _, err = parse_baseline_toml(doc)
    assert parsed is None and match in err


def test_duplicate_or_missing_edge_fields():
    with pytest.raises(ValueError, match="duplicate key"):
        parse_layer_edges([row(PATH), row(PATH)])
    with pytest.raises(ValueError, match="source"):
        parse_layer_edges([{key: val for key, val in row(PATH).items() if key != "source"}])


@pytest.mark.parametrize("section,typo", [
    ("layer_edges = []", "layer_edges"),
    ("[[clone_family]]\nid='abc'\ntokens=10\nmembers=['a','b']\ncounts=1", "counts"),
    ("[cycles.pkg]\nmodules=1\nin_cycle=0\nacyclic=['a']\ncyclec=[]", "cyclec"),
    ("[limits]\nwarn_lnes=100", "warn_lnes"),
])
def test_unknown_baseline_fields_refused_before_canonicalization(section, typo):
    out, changed, err = migrate_baseline_text(HEADER + section + "\n", warn_lines=1, hard_fail_lines=2)
    assert out is None and not changed and typo in err


@pytest.mark.parametrize("detector", ["goodfence/1", "goodfence/2"])
@pytest.mark.parametrize("remeasure", [False, True])
def test_baseline_migration_preserves_all_layer_keys(detector, remeasure):
    cycles = {"python:pkg": {"modules": 1, "acyclic": ["src/a.py"], "in_cycle": 0}}
    suppressions = {"python:pkg": 1}
    key_set = frozenset({PATH, UNRESOLVED, EXTERNAL})
    old = CloneFamily("old", 15, ("a::f", "b::f"))
    new = CloneFamily("new", 29, ("a::f", "b::f"))
    text = format_baseline_toml([old], cycles, suppressions, layer_edges=key_set, detector=detector)
    assert text.index("[suppressions]") < text.index("[[layer_edge]]")
    next_detector = "goodfence/1" if detector == "goodfence/2" else "goodfence/2"
    remeasured = (next_detector, [new]) if remeasure else None
    migrated, changed, err = migrate_baseline_text(text, warn_lines=1, hard_fail_lines=2, remeasured=remeasured)
    assert err is None and changed == remeasure
    doc, families, err = parse_baseline_toml(migrated)
    assert err is None and doc["detector"] == (next_detector if remeasure else detector)
    assert families == ([new] if remeasure else [old])
    assert parse_layer_edges(doc["layer_edge"]) == key_set
    assert doc["cycles"] == cycles and doc["suppressions"] == suppressions


def test_layer_baseline_migration_preserves_crlf_convention():
    text = (HEADER + format_layer_edges([PATH])).replace("\n", "\r\n")
    migrated, changed, err = migrate_baseline_text(text, warn_lines=1, hard_fail_lines=2)
    assert err is None and changed
    assert migrated.endswith("\r\n") and "\n" not in migrated.replace("\r\n", "")
    assert parse_layer_edges(tomllib.loads(migrated)["layer_edge"]) == {PATH}


def test_bundle_rejects_orphan_lang_and_destination_kind_but_allows_stale_paths():
    invalid = frozenset({replace(PATH, rule="missing"), replace(PATH, lang="jsts"),
                         replace(PATH, kind="external", target="lib")})
    errs = validate_layer_bundle(rules(), invalid, [])
    assert len(errs) == 3
    assert any("orphan" in err for err in errs)
    assert any("language" in err for err in errs)
    assert any("destination kind" in err for err in errs)
    assert validate_layer_bundle(rules(), frozenset({PATH, UNRESOLVED}), []) == []


def waiver(key=PATH, **changes):
    return ({"id": "W-edge", "rule": "goodfence-layer-forbidden", "symbol": key.canonical_json(),
             "reason": "Retire old adapter.", "expires": "2027-01-01"} | changes)


@pytest.mark.parametrize("change", [
    {"symbol": "*"}, {"symbol": None}, {"symbol": PATH.canonical_json() + " "},
    {"symbol": '["boundary","python","src/a.py","path","private/b.py","extra"]'},
    {"symbol": json.dumps(PATH.as_tuple())}, {"expires": "20270101"}, {"expires": "2027-02-29"},
    {"reason": " "}, {"extra": True}, {"rule": "goodfence-layer-unresolved"},
    {"rule": "goodfence-layer-input-integrity"}, {"rule": "goodfence-layer-debt-stale"},
])
def test_layer_waiver_requires_exact_shape_and_anchor(change):
    item = waiver(**change)
    if change == {"symbol": None}:
        del item["symbol"]
    assert validate_layer_bundle(rules(waivable=True), frozenset(), [item])


def test_waiver_bundle_rejects_overlap_duplicates_and_nonwaivable_rules():
    empty = frozenset()
    waivable = rules(waivable=True)
    assert validate_layer_bundle(waivable, empty, [waiver()]) == []
    assert validate_layer_bundle(rules(), empty, [waiver()])
    assert validate_layer_bundle(waivable, frozenset({PATH}), [waiver()])
    assert validate_layer_bundle(waivable, empty, [waiver(), waiver(id="W-2")])
    assert validate_layer_bundle(waivable, empty, [waiver(), {"rule": "legacy", "id": "W-edge"}])
    unresolved = waiver(UNRESOLVED, rule="goodfence-layer-unresolved")
    assert validate_layer_bundle(waivable, empty, [unresolved]) == []
    assert validate_layer_bundle((), empty, [waiver()])


def test_compiled_glob_alternatives_and_general_patterns_match_together():
    from goodfence.config import _match_glob_pattern

    patterns = ("./out/**", "**/*.py", "lib/**/test?.ts", "a/[bc]", "out/**")
    for path in ("out", "out/file", "./out/d/file", "foo.py", "x/foo.py", "lib/a/test1.ts", "a/b", "a/d", "x.ts"):
        assert matches_any_glob(path, patterns) == any(_match_glob_pattern(path, g) for g in patterns)


@pytest.mark.parametrize("lang", ["cpp", "kotlin", "swift"])
def test_unsupported_or_unconfigured_layer_is_a_configuration_error(lang):
    from goodfence.config_values import ConfigDiagnostic

    cfg, err = parse_config(f"""schema=1
[[layers.forbid]]
id='boundary'
langs=['{lang}']
from=['a/**']
to=['b/**']
reason='test'
""")
    assert cfg is None and isinstance(err, ConfigDiagnostic)
