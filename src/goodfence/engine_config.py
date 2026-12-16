"""Canonical, snapshot-independent engine resolver settings."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from operator import attrgetter

from goodfence.config_values import (
    CONFIG_REL, _MAX_ENTRIES, _RULE_ID, _array, _roots, _selectors, _strings, _valid_literal,
    assembly_name, dll_name, engine_path, namespace_name, package_name, shader_header, toml_str,
)


@dataclass(frozen=True, slots=True)
class Package:
    name: str
    root: str


@dataclass(frozen=True, slots=True)
class Mount:
    prefix: str
    root: str


@dataclass(frozen=True, slots=True)
class Search:
    id: str
    from_globs: tuple[str, ...]
    include_roots: tuple[str, ...]
    quote_roots: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Assembly:
    name: str
    guid: str | None = None


@dataclass(frozen=True, slots=True)
class Wgsl:
    package_root: str = "."
    external_packages: tuple[str, ...] = ()
    package: tuple[Package, ...] = ()


@dataclass(frozen=True, slots=True)
class Hlsl:
    include_roots: tuple[str, ...] = ()
    external_includes: tuple[str, ...] = ()
    search: tuple[Search, ...] = ()
    mount: tuple[Mount, ...] = ()


@dataclass(frozen=True, slots=True)
class Gdshader:
    project_root: str = "."


@dataclass(frozen=True, slots=True)
class Csharp:
    unity: bool = False
    external_namespaces: tuple[str, ...] = ()
    external_assemblies: tuple[Assembly, ...] = ()


@dataclass(frozen=True, slots=True)
class EngineOptions:
    wgsl: Wgsl = Wgsl()
    hlsl: Hlsl = Hlsl()
    gdshader: Gdshader = Gdshader()
    csharp: Csharp = Csharp()


def _table(row, at, required=(), optional=()):
    if not isinstance(row, Mapping):
        raise ValueError(f"{at} must be a table")
    if missing := set(required).difference(row):
        raise ValueError(f"{at} missing fields {sorted(missing)}")
    if unknown := set(row).difference(required, optional):
        raise ValueError(f"{at} unknown fields {sorted(unknown)}")
    return row


def _rows(row, key, label):
    rows = row.get(key, [])
    if not isinstance(rows, list) or len(rows) > _MAX_ENTRIES:
        raise ValueError(f"{label}.{key} must be an array of at most {_MAX_ENTRIES} entries")
    for index, item in enumerate(rows, 1):
        yield item, f"{label}.{key}[{index}]"


def _local_roots(row, key, at):
    roots = _roots(row, key, at)
    if not all(map(engine_path, roots)):
        raise ValueError(f"{at}.{key} invalid root")
    return roots


def _root(row, key, at):
    return _local_roots({key: [row.get(key, ".")]}, key, at)[0]


def _contains(parent, child):
    return parent == "." or parent == child or child.startswith(parent + "/")


def _externals(row, label, key, valid, kind):
    names = _strings(row, key, label, empty=True)
    if not all(map(valid, names)):
        raise ValueError(f"{label} invalid external {kind}")
    return names


def _wgsl(row, label):
    _table(row, label, optional=("package_root", "external_packages", "package"))
    root = _root(row, "package_root", label)
    external = _externals(row, label, "external_packages", package_name, "package")
    packages = {}
    for item, at in _rows(row, "package", label):
        _table(item, at, ("name", "root"))
        name = item["name"]
        if not _valid_literal(name) or not package_name(name) or name in external or name in packages:
            raise ValueError(f"{at} invalid or conflicting package name")
        local = _root(item, "root", at)
        if _contains(local, root) or any(
            _contains(local, p.root) or _contains(p.root, local) for p in packages.values()
        ):
            raise ValueError(f"{at} overlapping package root")
        packages[name] = Package(name, local)
    return Wgsl(root, external, tuple(packages[k] for k in sorted(packages)))


def _search(row, label):
    profiles = {}
    for item, at in _rows(row, "search", label):
        _table(item, at, ("id", "from", "include_roots"), ("quote_roots",))
        name = item["id"]
        if not isinstance(name, str) or not _RULE_ID.fullmatch(name) or name in profiles:
            raise ValueError(f"{at} invalid or duplicate search ID")
        sources = _selectors(item, "from", at)
        if not all(map(engine_path, sources)):
            raise ValueError(f"{at} invalid search selector")
        include = _local_roots(item, "include_roots", at)
        quote = _local_roots(item, "quote_roots", at)
        if set(include).intersection(quote):
            raise ValueError(f"{at} duplicate root across quote_roots and include_roots")
        profiles[name] = Search(name, sources, include, quote)
    return tuple(profiles[k] for k in sorted(profiles))


def _hlsl(row, label):
    _table(row, label, optional=("include_roots", "external_includes", "search", "mount"))
    roots = _local_roots(row, "include_roots", label)
    external = _externals(row, label, "external_includes", lambda s: shader_header(s.removesuffix("/**")), "include")
    mounts = {}
    for item, at in _rows(row, "mount", label):
        _table(item, at, ("prefix", "root"))
        prefix = item["prefix"]
        if not _valid_literal(prefix) or not shader_header(prefix) or not (
            prefix.startswith("/") or prefix == "Assets" or re.fullmatch("Packages/[^/]+", prefix)
        ):
            raise ValueError(f"{at} invalid mount prefix")
        if any(_contains(other, prefix) or _contains(prefix, other) for other in mounts):
            raise ValueError(f"{at} overlapping mount prefix")
        mounts[prefix] = Mount(prefix, _root(item, "root", at))
    return Hlsl(roots, external, _search(row, label), tuple(mounts[k] for k in sorted(mounts)))


def _csharp(row, label):
    _table(row, label, optional=("unity", "external_namespaces", "external_assemblies"))
    unity = row.get("unity", False)
    if type(unity) is not bool:
        raise ValueError(f"{label}.unity must be a Boolean")
    namespaces = _externals(row, label, "external_namespaces", namespace_name, "namespace")
    assemblies = {}
    guids = set()
    for item, at in _rows(row, "external_assemblies", label):
        guid = None
        if isinstance(item, str):
            name = item
        else:
            _table(item, at, ("name", "guid"))
            name, guid = item["name"], item["guid"]
            if not isinstance(guid, str) or not re.fullmatch("[a-fA-F0-9]{32}", guid):
                raise ValueError(f"{at} invalid assembly GUID")
            guid = guid.lower()
            if guid in guids:
                raise ValueError(f"{at} duplicate assembly GUID")
            guids.add(guid)
        if not _valid_literal(name) or name in assemblies or not (
            assembly_name(name) or guid is None and name.startswith("dll:") and dll_name(name[4:])
        ):
            raise ValueError(f"{at} invalid or duplicate external assembly")
        assemblies[name] = Assembly(name, guid)
    return Csharp(unity, namespaces, tuple(assemblies[k] for k in sorted(assemblies)))


def parse_engine(table: Mapping[str, object]) -> tuple[EngineOptions, dict]:
    label = f"{CONFIG_REL}: layers"
    if not isinstance(table, Mapping):
        raise ValueError(f"{label} must be a table")
    rest = dict(table)
    wgsl = _wgsl(rest.pop("wgsl", {}), label + ".wgsl")
    hlsl = _hlsl(rest.pop("hlsl", {}), label + ".hlsl")
    gd = _table(rest.pop("gdshader", {}), label + ".gdshader", optional=("project_root",))
    gdshader = Gdshader(_root(gd, "project_root", label + ".gdshader"))
    csharp = _csharp(rest.pop("csharp", {}), label + ".csharp")
    return EngineOptions(wgsl, hlsl, gdshader, csharp), rest


def _assembly(item: Assembly) -> str:
    if item.guid is None:
        return toml_str(item.name)
    return "{ name = " + toml_str(item.name) + ", guid = " + toml_str(item.guid.lower()) + " }"


def format_engine(options: EngineOptions) -> str:
    lines = []
    wg, hl, gd, cs = options.wgsl, options.hlsl, options.gdshader, options.csharp
    if wg != Wgsl():
        lines.append("[layers.wgsl]")
        if wg.package_root != ".":
            lines.append(f"package_root = {toml_str(wg.package_root)}")
        if wg.external_packages:
            lines.append(f"external_packages = {_array(wg.external_packages)}")
        for package in sorted(wg.package, key=attrgetter("name")):
            lines.extend(("", "[[layers.wgsl.package]]", f"name = {toml_str(package.name)}",
                          f"root = {toml_str(package.root)}"))
    if hl != Hlsl():
        lines.extend(("", "[layers.hlsl]"))
        if hl.include_roots:
            lines.append(f"include_roots = {_array(hl.include_roots, ordered=True)}")
        if hl.external_includes:
            lines.append(f"external_includes = {_array(hl.external_includes)}")
        for profile in sorted(hl.search, key=attrgetter("id")):
            lines.extend(("", "[[layers.hlsl.search]]", f"id = {toml_str(profile.id)}",
                          f"from = {_array(profile.from_globs)}"))
            if profile.quote_roots:
                lines.append(f"quote_roots = {_array(profile.quote_roots, ordered=True)}")
            lines.append(f"include_roots = {_array(profile.include_roots, ordered=True)}")
        for mount in sorted(hl.mount, key=attrgetter("prefix")):
            lines.extend(("", "[[layers.hlsl.mount]]", f"prefix = {toml_str(mount.prefix)}",
                          f"root = {toml_str(mount.root)}"))
    if gd != Gdshader():
        lines.extend(("", "[layers.gdshader]", f"project_root = {toml_str(gd.project_root)}"))
    if cs != Csharp():
        lines.extend(("", "[layers.csharp]"))
        if cs.unity:
            lines.append("unity = true")
        if cs.external_namespaces:
            lines.append(f"external_namespaces = {_array(cs.external_namespaces)}")
        if cs.external_assemblies:
            values = sorted(cs.external_assemblies, key=attrgetter("name"))
            lines.append("external_assemblies = [" + ", ".join(map(_assembly, values)) + "]")
    return "\n".join(lines).lstrip("\n")
