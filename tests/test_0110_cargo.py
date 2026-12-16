"""S2 policy authority, bounded decoding and Cargo v4 identity tests."""

from dataclasses import FrozenInstanceError, replace
import json
import tomllib

import pytest

from goodfence import lockfile_cargo as cargo
from goodfence.lockfile_cargo import CargoInputError, parse_cargo_lock
from goodfence.lockfile_config import (
    CargoLockPolicy,
    diff_cargo_policy,
    format_cargo_policy,
    parse_cargo_policy,
)

HEADER = "version = 4\n"
REG = "registry+https://example.org/index"
SPARSE = "sparse+https://example.org/index/"
GIT = "git+https://example.org/dep?branch=main"
SHA = "0123456789abcdef" * 4
PREFIX = "config.lockfiles.cargo."
PERMISSIONS = (
    "allow_version_change", "allow_new_packages", "allow_source_change",
    "allow_checksum_change", "allow_dep_edge_add",
)


def package(name="a", version="1.0.0", source=None, checksum=None, deps=None, *, unused=False):
    table = "patch.unused" if unused else "package"
    lines = ["[[" + table + "]]", f'name = "{name}"', f'version = "{version}"']
    for key, value in (("source", source), ("checksum", checksum), ("dependencies", deps)):
        if value is not None:
            lines.append(f"{key} = {json.dumps(value)}")
    return "\n".join(lines) + "\n"


def graph(*records):
    return parse_cargo_lock((HEADER + "".join(records)).encode())


def invalid(text, reason=None, rule="malformed"):
    with pytest.raises(CargoInputError) as caught:
        parse_cargo_lock(text.encode() if isinstance(text, str) else text)
    assert caught.value.rule == "goodfence-lockfile-" + rule
    if reason is not None:
        assert caught.value.reason == reason


def test_canonical_config():
    default = CargoLockPolicy()
    assert parse_cargo_policy({}) == parse_cargo_policy({"cargo": {}}) == default
    assert format_cargo_policy(default) == ""
    enabled = parse_cargo_policy({"cargo": {"enabled": True, "paths": ['é"/Cargo.lock', "Cargo.lock"]}})
    assert enabled.paths == ("Cargo.lock", 'é"/Cargo.lock')
    rendered = format_cargo_policy(enabled)
    assert rendered == (
        '[lockfiles.cargo]\nenabled = true\npaths = ["Cargo.lock", "\\u00e9\\"/Cargo.lock"]\n'
        'allow_version_change = false\nallow_new_packages = false\nallow_source_change = false\n'
        'allow_checksum_change = false\nallow_dep_edge_add = false\n'
    )
    assert parse_cargo_policy(tomllib.loads(rendered)["lockfiles"]) == enabled
    with pytest.raises(FrozenInstanceError):
        enabled.enabled = False


@pytest.mark.parametrize("raw", [
    None, [], True, 0, {"npm": {}}, {"cargo": []}, {"cargo": False},
    {"cargo": {"allow_version_bump": True}}, {"cargo": {"allow_version_downgrade": False}},
    {"cargo": {"enabled": False, "typo": True}},
])
def test_strict_table(raw):
    with pytest.raises(ValueError):
        parse_cargo_policy(raw)


@pytest.mark.parametrize("key", ("enabled", *PERMISSIONS))
@pytest.mark.parametrize("value", [0, 1, "true", [], None])
def test_exact_bool(key, value):
    with pytest.raises(ValueError):
        parse_cargo_policy({"cargo": {key: value}})


@pytest.mark.parametrize("paths", [
    [], "Cargo.lock", [1], [""], ["Cargo.lock", "Cargo.lock"], ["ß/Cargo.lock", "ss/Cargo.lock"],
    ["C:lib/Cargo.lock"], ["x\\Cargo.lock"], ["."], ["../Cargo.lock"], ["x/./Cargo.lock"],
    ["a//Cargo.lock"], ["/Cargo.lock"], ["x /Cargo.lock"], ["x\n/Cargo.lock"],
    ["x\u200b/Cargo.lock"], ["cargo.lock"], ["Cargo.lock/"], ["x/.Git/Cargo.lock"],
    [".GOODFENCE/Cargo.lock"], ["[lib]/Cargo.lock"], ["x?/Cargo.lock"], ["*/Cargo.lock"],
    ["é" * 507 + "a/Cargo.lock"], [f"{i}/Cargo.lock" for i in range(17)],
])
def test_path_refusal_even_if_disabled(paths):
    with pytest.raises(ValueError):
        parse_cargo_policy({"cargo": {"paths": paths}})


def test_path_bound_and_reordering():
    paths = ["é" * 506 + "a/Cargo.lock", *(f"{i}/Cargo.lock" for i in range(15))]
    assert len(paths[0].encode()) == 1024
    policy = parse_cargo_policy({"cargo": {"paths": paths}})
    assert policy.paths == tuple(sorted(paths))
    assert diff_cargo_policy(policy, replace(policy, paths=tuple(paths))) == ((), ())


def test_activation_retirement_and_mixed_grants():
    default = CargoLockPolicy()
    active = replace(default, enabled=True)
    assert diff_cargo_policy(default, active) == ((PREFIX + "enabled enabled",), ())
    assert diff_cargo_policy(active, default) == ((PREFIX + "enabled disabled",), ())
    old = replace(active, paths=("z/Cargo.lock", "a/Cargo.lock"), allow_dep_edge_add=True)
    new = replace(default, allow_new_packages=True, allow_checksum_change=True)
    loose, tight = diff_cargo_policy(old, new)
    assert loose == tuple(PREFIX + s for s in [
        "enabled disabled", "paths removed `a/Cargo.lock" + chr(96),
        "paths removed `z/Cargo.lock" + chr(96),
        "paths added `Cargo.lock" + chr(96),
        "allow_new_packages enabled", "allow_checksum_change enabled",
    ])
    assert tight == (PREFIX + "allow_dep_edge_add disabled",)


@pytest.mark.parametrize("key", PERMISSIONS)
def test_dormant_authority(key):
    default = CargoLockPolicy()
    grant = replace(default, **{key: True})
    assert diff_cargo_policy(default, grant) == ((PREFIX + key + " enabled",), ())
    assert diff_cargo_policy(grant, default) == ((), (PREFIX + key + " disabled",))
    changed = replace(grant, paths=("tools/Cargo.lock",))
    assert diff_cargo_policy(grant, changed) == ((
        PREFIX + "paths removed `Cargo.lock`",
        PREFIX + "paths added `tools/Cargo.lock`",
    ), ())


@pytest.mark.parametrize("value", ["3", "5", "-1", "0x10"])
def test_unsupported_version(value):
    invalid(f"version = {value}\n" + package(), "version", "unsupported-version")


@pytest.mark.parametrize("value", ["true", "false", "4.0", '"4"', "[]"])
def test_header_exact_type(value):
    invalid(f"version = {value}\n" + package())


@pytest.mark.parametrize("text", [
    "", package(), HEADER, HEADER + HEADER, "package = []", "root = 4",
    "[metadata]", "[[other]]", "package = [{}]", "[package]", "package.name = 'x'",
    "[[package]]\nname = 'a'", "[[package]]\nversion = '1.0.0'", "[[package]]\nname = 1",
    "version = '''4'''", 'version = """4"""', 'version = "oops',
    package() + 'replace = "b"', package() + "dependencies = [1]",
    package() + 'dependencies = ["a" "b"]', package() + "source = {}",
    package() + "unknown = 0", package() + "[metadata]", package(unused=True),
    package() + package(unused=True, deps=[]), package() + "[patch]\nother = 4",
    package() + "[patch]\nunused = []",
])
def test_unsupported_shapes(text):
    invalid(text if text.startswith("version") or text == package() else HEADER + text)


def test_literals_escapes_comments_and_crlf():
    text = r'''version = 4 # [[[[
    [[ package ]]
    name = "\u0061"
    version = '1.0.0'
    dependencies = [ # "][[[[
       'child', # [[patch.unused]]
    ]
    [[package]]
    name = 'child'
    version = "0.2.0"
    [patch]
    [[ patch . unused ]]
    name = 'unused'
    version = '1.2.3' '''
    g = parse_cargo_lock(text.replace("\n", "\r\n").encode())
    assert len(g.packages) == 2 and len(g.unused) == 1 and len(g.edges) == 1
    invalid(HEADER + package() + r'dependencies = ["a\"#]]][[package]]"]', "dependency")
    invalid(b"\xff", "utf8")
    invalid(HEADER + package() + r'source = "\q"', "toml")


def test_catalog_identity_and_immutability():
    g = graph(package(deps=["z", "c"]), package("z"), package("c"), package(unused=True))
    record = g.packages["a", "1.0.0", None]
    assert record.dependencies == ("c", "z")
    assert record.key in g.unused
    with pytest.raises(TypeError):
        g.packages[record.key] = record
    with pytest.raises(FrozenInstanceError):
        record.checksum = SHA
    invalid(HEADER + package() * 2, "duplicate-key")
    invalid(HEADER + package() + package(unused=True) * 2, "duplicate-key")
    invalid(HEADER + package(deps=["z"]) + package("z", unused=True), "unresolved-dependency")


@pytest.mark.parametrize("version", [
    "0.38.0+1.3.281", "0.6.0+11769913", "0.4.0+sdk-1.4.341.0", "1.1.3+spec-1.1.0",
    "0.25.19+spec-1.1.0", "1.1.5+spec-1.1.0", "0.11.1+wasi-snapshot-preview1", "1.0.4+wasi-0.2.12",
    "18446744073709551615.0.0-0.01ab+003", "0.0.1--",
])
def test_versions(version):
    assert ("_A-1", version, None) in graph(package("_A-1", version)).packages


@pytest.mark.parametrize("version", [
    "1.0", "1.2.03", "01.0.0", "1.0.0-01", "1.0.0-abc.02", "1.0.0+", "1.0.0+a..b",
    "1.0.0-.", "1.0.0-a_b", "1.0.0.1", "1.0.0 ", "1.0.0-β", "0.18446744073709551616.0",
])
def test_invalid_versions(version):
    invalid(HEADER + package(version=version), "version")


@pytest.mark.parametrize("name", ["", "-x", "é", "a b", "a.b"])
def test_invalid_names(name):
    invalid(HEADER + package(name), "name")


@pytest.mark.parametrize("source", [
    REG, SPARSE, "registry+file:///opt/index", GIT + "#" + SHA,
    "git+ssh://git@host:22/pkg?tag=v%201#" + SHA[:40], "git+git://host/path#" + SHA,
    "git+file:///a?rev=main#" + SHA,
])
def test_exact_sources(source):
    assert ("a", "1.0.0", source) in graph(package(source=source, checksum=SHA)).packages


@pytest.mark.parametrize("source", [
    "", "https://a/b", "registry+ssh://a/b", "sparse+file:///a", "registry+https://a/%gg",
    "registry+https://a:123456/b", "registry+https://u:" + "p@host/index",
    GIT, GIT + "#" + SHA.upper(), GIT + "#abc", "git+https://a/b?foo=c#" + SHA,
])
def test_invalid_sources(source):
    invalid(HEADER + package(source=source), "source")


@pytest.mark.parametrize("checksum", [SHA.upper(), "", SHA[:-1], "g" * 64])
def test_invalid_checksums(checksum):
    invalid(HEADER + package(checksum=checksum), "checksum")


def test_lookup_priority_and_qualification():
    precise = GIT + "#" + SHA
    deps = ["shared 1.0.0", f"shared 1.0.0 ({REG})", f"shared 1.0.0 ({GIT})"]
    g = graph(package(deps=deps), *(package("shared", source=s) for s in [REG, None, precise]))
    assert len(g.packages) == 4
    assert {child[2] for _, child in g.edges} == {None, REG, precise}
    bare = graph(package(deps=["shared"]), package("shared", source=REG), package("shared"))
    assert next(iter(bare.edges))[1][2] is None
    invalid(HEADER + package(deps=[f"shared 1.0.0 ({precise})"]) + package("shared", source=precise), "dependency")


def test_ambiguity():
    for sources in [(REG, SPARSE), (GIT + "#" + SHA, GIT + "#" + "a" * 40)]:
        entries = "".join(package("b", source=s) for s in sources)
        dep = "b 1.0.0" if REG in sources else f"b 1.0.0 ({GIT})"
        invalid(HEADER + package(deps=[dep]) + entries, "ambiguous-dependency")
    versions = package("b") + package("b", "1.0.1")
    invalid(HEADER + package(deps=["b"]) + versions, "ambiguous-dependency")
    invalid(HEADER + package(deps=["b 1.0.2"]) + versions, "unresolved-dependency")
    for dup in ["b", "b 1.0.0"]:
        invalid(HEADER + package(deps=["b", dup]) + package("b"), "duplicate-dependency")


@pytest.mark.parametrize("dep", ["", " a", "a ", "a\t1.0.0", "a  1.0.0", "a (foo)", "a 1.0.0 ()"])
def test_exact_dependency_grammar(dep):
    invalid(HEADER + package(deps=[dep]), "dependency")


def test_byte_limits():
    body = (HEADER + package() + "#").encode()
    full = body.ljust(cargo.MAX_LOCKFILE_BYTES, b"x")
    assert parse_cargo_lock(full).packages
    invalid(full + b"\xff", "bytes", "limit")
    for record in (
        package("x" * 257), package(version="1.0.0+" + "a" * 251),
        package(source="x" * 8193), package(deps=["é" * 4097]),
    ):
        invalid(HEADER + record, "field-bytes", "limit")


@pytest.mark.parametrize("error,reason,rule", [
    (RecursionError, "recursion", "malformed"), (MemoryError, "decode-resource", "limit"),
    (OverflowError, "decode-resource", "limit"),
])
def test_decode_exception(monkeypatch, error, reason, rule):
    def fail(_):
        raise error
    monkeypatch.setattr(tomllib, "loads", fail)
    invalid(HEADER + package(), reason, rule)


def test_preflight_precedes_toml(monkeypatch):
    monkeypatch.setattr(tomllib, "loads", lambda _: pytest.fail("general decoder reached"))
    prefix = HEADER + package() + "dependencies = "
    invalid(prefix + "[" * 5000 + "]" * 5000, "nesting", "limit")
    invalid(HEADER + "[[patch.unused.extra]]", "nesting", "limit")
    invalid(HEADER + package() * 16384 + package(unused=True), "packages", "limit")
    invalid(prefix + "[" + '"a",' * 131073 + "]", "dependencies", "limit")
    invalid(prefix + "[\n" + ' "a",\n' * 131073 + "]\n", "dependencies", "limit")
    for text in ["x = 1", "x.y = 1", "name = '''multi'''", "dependencies = [{}]", "[metadata]"]:
        invalid(HEADER + package() + text)


def test_exact_package_and_dependency_limits():
    records = []
    for i in range(16384):
        children = [f"c{(i+j+1)%16384}" for j in range(8)]
        records.append(package(f"c{i}", deps=children))
    g = graph(*records)
    assert len(g.packages) == cargo.MAX_LOCKFILE_PACKAGES
    assert len(g.edges) == cargo.MAX_LOCKFILE_DEP_ENTRIES


def test_decoded_shape_rechecked(monkeypatch):
    for value in [
        {"version": True}, {"version": 4, "package": {}}, {"version": 4, "package": [1]},
        {"version": 4, "package": [{}], "patch": {"unused": 0}},
        {"version": 4, "package": [{"name": "a", "version": "1.0.0", "dependencies": "a"}]},
    ]:
        monkeypatch.setattr(tomllib, "loads", lambda _: value)
        invalid(HEADER + package())


def test_complete_keys_without_dependencies():
    keys = {("x", "1.0.0", REG), ("x", "1.0.0", None), ("x", "2.0.0", REG)}
    g = graph(*(package(*key) for key in keys))
    assert g.packages.keys() == keys


def test_field_bounds_are_inclusive():
    name = "x" * 256
    version = "1.0.0+" + "y" * 250
    source = REG.ljust(8192, "z")
    assert (name, version, source) in graph(package(name, version, source)).packages
    qualified = REG.ljust(8192 - len("x 1.0.0 ()"), "z")
    g = graph(package("x", source=qualified), package(deps=[f"x 1.0.0 ({qualified})"]))
    assert len(g.edges) == 1


def test_ordinary_header_lexing(monkeypatch):
    monkeypatch.setattr(tomllib, "loads", lambda _: pytest.fail("general decoder reached"))
    for form in ["[[pack age]]", "[[patch.un used]]", "[[patch.unused] ]", "[[pa tch.unused]]"]:
        invalid(HEADER + form + "\n", "profile")
