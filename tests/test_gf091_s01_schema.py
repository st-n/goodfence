"""Schema 1 search grammar, ordered roots, and canonical serialization."""

from dataclasses import replace
import tomllib

import pytest

from goodfence.config import format_config, parse_config
from goodfence.config_values import CppLayerConfig, CppSearch
from goodfence.langs._cpp_resolve import STANDARD_HEADERS
from goodfence.layer_config import _STANDARD_HEADERS, format_layer_rules, parse_layers

PROFILE = {"id": "core", "from": ["src/**"], "include_roots": ["inc"]}
RULE = {"id": "core", "langs": ["cpp"], "from": ["src/**"], "to": ["secret/**"], "reason": "Boundary"}
LANGS = {"cpp", "python", "rust"}


def parse(*profiles, rules=None, **fields):
    cpp = {"include_roots": ["flat"], "search": list(profiles)} | fields
    return parse_layers({"cpp": cpp, "forbid": [RULE] if rules is None else rules}, LANGS)


def canonical(cfg):
    fields = vars(cfg).copy()
    del fields["schema"]
    return format_config(**fields)


def test_canonical_round_trip_and_sort_keys():
    text = """
languages = ["cpp", "rust"]
[layers.cpp]
include_roots = ["z", ".", "a"]
internal_headers = ["mod/**", "A"]
external_headers = ["sdk/**", "B"]
generated_headers = ["z.h", "Foo.generated.h"]
uht_generated_headers = true

[[layers.cpp.search]]
id = "z"
from = ["é/**", "a/**", "Z/**"]
quote_roots = []
include_roots = []
system_roots = []

[[layers.cpp.search]]
id = "core"
from = ["é/**", "Z/**", "a/**"]
quote_roots = ["z", "a"]
include_roots = ["inc/β", "inc/a"]
system_roots = ["sys/z", "sys/a"]
entry_root = "sys/a"

[[layers.forbid]]
id = "z"
langs = ["rust", "cpp"]
from = ["z/**", "a/**"]
to = ["secret/z", "secret/a"]
except_from = ["z/legacy", "a/legacy"]
dev = false
waivable = true
reason = "Portable 🚀"

[[layers.forbid]]
id = "core"
langs = ["cpp"]
from = ["src/**"]
to_external = ["sdk/**", "A+B.h"]
except_from = []
waivable = false
reason = "No SDK"
"""
    cfg, error = parse_config(text)
    assert error is None
    sources = ("Z/**", "a/**", "é/**")
    assert cfg.cpp == CppLayerConfig(
        ("z", ".", "a"), ("A", "mod/**"), ("B", "sdk/**"),
        generated_headers=("Foo.generated.h", "z.h"), uht_generated_headers=True,
        search=(
            CppSearch("core", sources, ("inc/β", "inc/a"), ("z", "a"), ("sys/z", "sys/a"), "sys/a"),
            CppSearch("z", sources, ()),
        ),
    )
    core, z = cfg.layer_rules
    assert core.id == "core" and core.to_external == ("A+B.h", "sdk/**")
    assert (z.langs, z.from_globs, z.to_globs, z.except_from) == (
        ("cpp", "rust"), ("a/**", "z/**"), ("secret/a", "secret/z"), ("a/legacy", "z/legacy"),
    )
    rendered = canonical(cfg)
    assert rendered.endswith(format_layer_rules((z, core)))
    assert "waivable = false" not in rendered and "except_from = []" not in rendered
    assert "dev = false" in rendered and "waivable = true" in rendered
    assert "compression" not in rendered and "target =" not in rendered
    first, last = tomllib.loads(rendered)["layers"]["cpp"]["search"]
    assert first["id"] == "core"
    assert last == {"id": "z", "from": list(sources), "include_roots": []}
    parsed, error = parse_config(rendered)
    assert error is None and parsed == cfg
    assert canonical(parsed) == rendered


def test_formatter_normalizes_direct_constructors_and_omits_new_defaults():
    rules, flat = parse()
    assert flat == CppLayerConfig(("flat",))
    assert format_config(cpp=flat, layer_rules=rules, compression="off") == format_config(cpp=flat, layer_rules=rules)
    a = CppSearch("a", ("z", "a"), ("z", "a"))
    cpp = replace(flat, search=(replace(a, id="z"), a))
    text = format_config(cpp=cpp, layer_rules=rules)
    assert "generated_headers" not in text and "compression" not in text
    data = tomllib.loads(text)["layers"]["cpp"]
    assert data["search"][0] == {"id": "a", "from": ["a", "z"], "include_roots": ["z", "a"]}
    assert data["search"][1]["id"] == "z"
    assert tomllib.loads(format_config(compression="warn"))["size"]["compression"] == "warn"
    with pytest.raises(ValueError, match="compression"):
        format_config(compression="enforce")


def test_independent_table_limits_and_namespaces():
    profiles = [PROFILE | {"id": f"p{i}"} for i in range(256)]
    rules = [RULE | {"id": f"p{i}", "langs": ["cpp" if i % 2 else "python"]} for i in range(256)]
    parsed, cpp = parse(*profiles, rules=rules)
    assert [r.id for r in parsed] == [p.id for p in cpp.search] == sorted(p["id"] for p in profiles)
    with pytest.raises(ValueError, match="search.*256"):
        parse(*profiles, PROFILE, rules=rules)
    with pytest.raises(ValueError, match="forbid.*256"):
        parse(*profiles, rules=rules + [RULE])


ARRAYS = [
    ("cpp", "include_roots"), ("cpp", "internal_headers"), ("cpp", "external_headers"),
    ("cpp", "generated_headers"), ("search", "quote_roots"), ("search", "include_roots"),
    ("search", "system_roots"), ("search", "from"), ("rule", "from"), ("rule", "to"),
    ("rule", "except_from"), ("rule", "to_external"),
]


def with_values(scope, field, values):
    if scope == "cpp":
        return parse(**{field: values})
    if scope == "search":
        return parse(PROFILE | {field: values})
    rule = RULE | {field: values}
    if field == "to_external":
        del rule["to"]
    return parse(rules=[rule])


@pytest.mark.parametrize("scope,field", ARRAYS)
def test_array_limits_types_and_local_duplicates(scope, field):
    values = [f"item{i}" for i in range(256)]
    with_values(scope, field, values)
    with_values(scope, field, ["x" * 1024])
    for invalid in (values + ["extra"], ["x" * 1025], ["x", "x"], "x", [True], [1], [[]], {}):
        with pytest.raises(ValueError, match=field):
            with_values(scope, field, invalid)


@pytest.mark.parametrize("field", ["from", "include_roots", "quote_roots", "system_roots", "reason"])
def test_unicode_byte_limit_and_categories(field):
    def attempt(value):
        if field == "reason":
            return parse(rules=[RULE | {"reason": value}])
        return parse(PROFILE | {field: [value]})

    attempt("é" * 512)
    for invalid in ("é" * 512 + "x", "a\x80b", "a\x00b", "a\u200db", "a\ud800b"):
        with pytest.raises(ValueError, match=field):
            attempt(invalid)


@pytest.mark.parametrize("name", ["", "1a", "A", "a.b", "a_b", "a\n", "aé", "x" * 65, 1, [], None])
def test_both_id_grammars(name):
    with pytest.raises(ValueError, match="id"):
        parse(PROFILE | {"id": name})
    with pytest.raises(ValueError, match="id"):
        parse(rules=[RULE | {"id": name}])


def test_selector_overlap_across_tables_and_fields():
    name = "a-" + "9" * 62
    profile = PROFILE | {"id": name, "include_roots": ["flat"]}
    rule = RULE | {"id": name, "except_from": ["src/**"]}
    rules, cpp = parse(profile, PROFILE, rules=[rule, RULE])
    assert len(cpp.search) == len(rules) == 2
    assert cpp.search[0].from_globs == cpp.search[1].from_globs == rules[0].except_from
    with pytest.raises(ValueError, match="duplicate profile ID"):
        parse(profile, profile)
    with pytest.raises(ValueError, match="duplicate rule ID"):
        parse(rules=[rule, rule])


@pytest.mark.parametrize("root", [
    "", " ", "a/ b", "a /b", " a", "a/β\u00a0", "C:foo", "z:/foo", "/dir", "//net", "a\\b",
    "a/./b", "..", "a/..", "a//b", "a/", "./a", "a/*", "?", "[x", "a]", ".git", "a/.goodfence/b",
])
def test_every_root_array_has_the_same_grammar(root):
    for scope, field in ARRAYS:
        if field.endswith("_roots"):
            with pytest.raises(ValueError, match=field):
                with_values(scope, field, [root])


@pytest.mark.parametrize("selector", ["", "a//b", "a/**x", "a/***/x", "!x", "a[bc]", "a\\b", "../x"])
def test_profile_selector_uses_rule_grammar(selector):
    with pytest.raises(ValueError, match="from"):
        parse(PROFILE | {"from": [selector]})


@pytest.mark.parametrize("left,right", [
    ("quote_roots", "include_roots"), ("quote_roots", "system_roots"), ("include_roots", "system_roots"),
])
def test_duplicate_slot_across_categories(left, right):
    with pytest.raises(ValueError, match="duplicate root"):
        parse(PROFILE | {left: ["."], right: ["."]})


def test_entry_root_uses_only_this_profiles_chain():
    profile = PROFILE | {"quote_roots": ["."], "system_roots": ["sdk"]}
    for entry in (".", "inc", "sdk"):
        _, cpp = parse(profile | {"entry_root": entry})
        assert cpp.search[0].entry_root == entry
    other = PROFILE | {"id": "other", "include_roots": ["other"]}
    for invalid in ("other", "flat", "INC", "./inc", "inc/", "", None, 1, ["inc"]):
        with pytest.raises(ValueError, match="entry_root"):
            parse(profile | {"entry_root": invalid}, other)


@pytest.mark.parametrize("field", list(PROFILE))
def test_missing_profile_field(field):
    with pytest.raises(ValueError, match=field):
        parse({k: v for k, v in PROFILE.items() if k != field})


@pytest.mark.parametrize("profile", [
    PROFILE | {"from": []}, PROFILE | {"generated_headers": []}, PROFILE | {"entry_roots": []},
    PROFILE | {"lang": "cpp"}, "core", 1, [], None,
])
def test_closed_profile_grammar(profile):
    with pytest.raises(ValueError, match="search"):
        parse(profile)


def test_closed_cpp_grammar_and_toml_keys():
    for bad in (None, [], {"search": [PROFILE]}, {"include_roots": [], "quote_roots": []}):
        with pytest.raises(ValueError, match="layers.cpp"):
            parse_layers({"cpp": bad, "forbid": [RULE]}, LANGS)
    for bad in (False, 1, "core", PROFILE):
        with pytest.raises(ValueError, match="search"):
            parse(search=bad)
    for bad in (0, 1, "true", [], {}, None):
        with pytest.raises(ValueError, match="uht_generated_headers"):
            parse(uht_generated_headers=bad)
    for text in ('[layers.cpp]\ngenerated_headers=[]\ngenerated_headers=[]',
                 '[[layers.cpp.search]]\nid="a"\nid="b"'):
        assert "malformed" in parse_config(text)[1]


def test_generated_names_exclude_the_entire_frozen_standard_set():
    assert _STANDARD_HEADERS == STANDARD_HEADERS
    for name in STANDARD_HEADERS:
        with pytest.raises(ValueError, match="generated_headers"):
            parse(generated_headers=[name])


@pytest.mark.parametrize("name", [
    "", "<a.h>", '"a.h"', "x/**", "*", "a?", "/", ".", "..", "a//b", "a/b/", "/x", "a/./x",
    "x/../a", "x\\a", "x:a", "x b", "é", "a[1]",
])
def test_generated_requires_exact_canonical_spelling(name):
    with pytest.raises(ValueError, match="generated_headers"):
        parse(generated_headers=[name])


@pytest.mark.parametrize("field", ["internal_headers", "external_headers"])
def test_generated_declarations_and_uht_conflicts(field):
    for selector in ("gen/**", "gen/src/**", "gen/src/x.h"):
        with pytest.raises(ValueError, match="overlap"):
            parse(generated_headers=["gen/src/x.h"], **{field: [selector]})
    with pytest.raises(ValueError, match="uht_generated_headers"):
        parse(uht_generated_headers=True, **{field: ["Foo.generated.h"]})
    parse(**{field: ["Foo.generated.h"]})
    _, cpp = parse(
        uht_generated_headers=True, generated_headers=["Foo.generated.h", "gen", "gen2/C++_1-.h"],
        **{field: ["gen/**", "Foo.generated.h/**", "Foo.Generated.h", "mod/Foo.generated.h"]},
    )
    assert cpp.uht_generated_headers and "Foo.generated.h" in cpp.generated_headers
