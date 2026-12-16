"""Snapshot-only Unity assembly ownership, explicit dependencies and role transitions."""

from __future__ import annotations

import json
import math
import posixpath
import re
import unicodedata
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from goodfence.config_values import assembly_name, dll_name
from goodfence.cycles import compute_sccs
from goodfence.langs._manifests import UNKNOWN, _json_object, external_candidate, path_candidate
from goodfence.layer_config import MAX_OPERAND_BYTES
from goodfence.layer_match import EngineContext
from goodfence.model import LayerCandidate, LayerRef, LayerSite, PackageGraph, Roles, UnityIndex
from goodfence.source_io import LayerInputReadError

_MANIFEST = "Packages/manifest.json"
_MAX_ENTRIES = 4096
_MAX_METADATA_FILES = 4096
_MAX_DEFINITIONS = 1024
_SUFFIXES = (".asmdef", ".asmref", ".asmdef.meta")
_BUILTINS = ("UnityEditor", "UnityEditor.TestRunner", "UnityEngine.TestRunner", "dll:nunit.framework.dll")
_GUID = re.compile(r"[0-9a-fA-F]{32}")
_BOOLS = ("allowUnsafeCode", "autoReferenced", "noEngineReferences", "overrideReferences")
_FIRST_PASS = ("Plugins", "Standard Assets", "Pro Standard Assets")
_LISTS = {
    "references", "includePlatforms", "excludePlatforms", "defineConstraints",
    "optionalUnityReferences", "precompiledReferences",
}
_FIELDS = set(_BOOLS) | _LISTS | {"name", "rootNamespace", "versionDefines"}
_FORMS = {"reference": "cs-asmref", "references": "cs-assembly", "precompiledReferences": "cs-dll"}
_RUNTIME = frozenset({"runtime"})
_SENSITIVE = frozenset({"editor", "tests"})


def _fold(value: str) -> str:
    return unicodedata.normalize("NFC", value).casefold()


def _ignored(path: str) -> bool:
    return any(part.startswith(".") or part.endswith("~") for part in path.split("/"))


def _inventory(ctx: EngineContext) -> tuple[list[str], list[str]]:
    """Inventory the complete Unity trees, including excluded and potentially hidden regions."""
    scripts, metadata = [], []
    seen = {}
    definitions = 0
    for path in sorted(ctx.paths.union(ctx.blocked)):
        if path.partition("/")[0] not in ("Assets", "Packages") or _ignored(path):
            continue
        lower = path.lower()
        script = lower.endswith(".cs")
        descriptor = lower.endswith(_SUFFIXES)
        issue = ctx.blocked.get(path)
        hiding = issue in ("symlink", "gitlink", "unsafe-ancestor")
        if issue and (hiding or script or descriptor or path == _MANIFEST):
            raise LayerInputReadError(path, issue)
        if not (script or descriptor or path == _MANIFEST):
            continue
        if descriptor and not path.endswith(_SUFFIXES):
            raise LayerInputReadError(path, "unity-descriptor-case")
        # Reserve a sidecar's implied descriptor spelling too, even if the exact file is absent.
        current = path
        while current:
            ctx.charge("probe")
            if current in ctx.blocked:
                raise LayerInputReadError(current, ctx.blocked[current])
            key = _fold(current)
            prior = seen.get(key)
            if prior == current:
                break
            if prior is not None:
                raise LayerInputReadError(path, "unity-path-collision", ascii(prior))
            seen[key] = current
            if current == path and path.endswith(".asmdef.meta"):
                current = path.removesuffix(".meta")
            else:
                current = posixpath.dirname(current)
        if script:
            scripts.append(path)
        else:
            metadata.append(path)
            definitions += path.endswith(".asmdef")
            if definitions > _MAX_DEFINITIONS or len(metadata) > _MAX_METADATA_FILES:
                raise LayerInputReadError(path, "unity-metadata-count-cap", fatal=True)
    if "Assets" not in ctx.dirs:
        raise LayerInputReadError("Assets", "unity-missing-assets")
    return scripts, metadata


def _read_metadata(ctx: EngineContext, paths: list[str]) -> Iterator[tuple[str, str]]:
    remaining = 16 << 20
    for path in paths:
        try:
            raw = ctx.read_bytes(path)
        except LayerInputReadError:
            raise
        except OSError as exc:
            raise LayerInputReadError(path, "unity-read") from exc
        remaining -= len(raw)
        if len(raw) > 1 << 20 or remaining < 0:
            raise LayerInputReadError(path, "unity-metadata-byte-cap", fatal=True)
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeError as exc:
            raise LayerInputReadError(path, "unity-encoding") from exc
        if "\0" in text:
            raise LayerInputReadError(path, "unity-nul")
        yield path, text.replace("\r\n", "\n").replace("\r", "\n")


@dataclass(frozen=True, slots=True)
class _Value:
    form: str
    operand: str
    line: int
    offset: int


_DELIMITER = re.compile(r'["{}\[\]]')
_KEY_END = re.compile(r"[ \t\n]*:")


def _preflight(ctx: EngineContext, path: str, text: str) -> list[_Value]:
    """Bound nesting before json.loads. Record string token starts in physical order.

    Only a top-level key selects an edge field. Schema validation below requires its
    value to be a single string or a flat string array before any sites can be used.
    """
    values = []
    pos = previous = depth = 0
    line = 1
    field = ""
    while match := _DELIMITER.search(text, pos):
        pos = match.end()
        token = match[0]
        if token in "[{":
            depth += 1
            if depth > 32:
                raise LayerInputReadError(path, "unity-json-depth-cap", fatal=True)
        elif token in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError
        else:
            value, pos = json.decoder.scanstring(text, pos)
            if "\0" in value:
                raise ValueError
            value.encode("utf-8")
            if path == _MANIFEST:
                continue
            if depth == 1 and _KEY_END.match(text, pos):
                field = value
            elif field in _FORMS and depth == (1 if field == "reference" else 2):
                if len(values) >= _MAX_ENTRIES:
                    raise LayerInputReadError(path, "unity-entry-cap", fatal=True)
                ctx.charge("contribution")
                start = match.start()
                line += text.count("\n", previous, start)
                previous = start
                values.append(_Value(_FORMS[field], value, line, start))
    return values


def _parse(ctx: EngineContext, path: str, text: str) -> tuple[dict, list[_Value]]:
    try:
        values = _preflight(ctx, path, text)
        doc = _json_object(text)
        stack = [doc]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                stack.extend(item.values())
            elif isinstance(item, list):
                stack.extend(item)
            elif isinstance(item, float) and not math.isfinite(item):
                raise ValueError
    except ValueError as exc:
        raise LayerInputReadError(path, "unity-json", getattr(exc, "cause", "")) from exc
    return doc, values


def _packages(ctx: EngineContext, doc: dict) -> None:
    deps = doc.get("dependencies", {})
    if not isinstance(deps, dict) or not all(isinstance(v, str) for v in deps.values()):
        raise LayerInputReadError(_MANIFEST, "unity-dependencies")
    if len(deps) > _MAX_ENTRIES:
        raise LayerInputReadError(_MANIFEST, "unity-entry-cap", fatal=True)
    for value in deps.values():
        if not value.startswith("file:"):
            continue
        operand = value[5:]
        if "%" in operand:
            raise LayerInputReadError(_MANIFEST, "unity-package-path")
        ctx.lookup("Packages", operand, parents=True, floor="Packages")
        directory = posixpath.normpath("Packages/" + operand)
        if directory == "Packages" or directory not in ctx.dirs or _ignored(directory):
            raise LayerInputReadError(_MANIFEST, "unity-package-directory")


def _guid(path: str, text: str) -> str:
    found = None
    for line in text.split("\n"):
        if not re.match(r"guid[ \t]*:", line):
            continue
        value = line.partition(":")[2].strip(" \t")
        if found is not None or not _GUID.fullmatch(value):
            raise LayerInputReadError(path, "unity-invalid-guid")
        found = value.lower()
    if found is None:
        raise LayerInputReadError(path, "unity-missing-guid")
    return found


def _identity(path: str, value: str) -> str:
    if not isinstance(value, str):
        raise LayerInputReadError(path, "unity-invalid-reference")
    if len(value.encode()) > MAX_OPERAND_BYTES:
        raise LayerInputReadError(path, "operand-byte-limit", fatal=True)
    if value.startswith("GUID:") and _GUID.fullmatch(value[5:]):
        return "GUID:" + value[5:].lower()
    if not assembly_name(value):
        raise LayerInputReadError(path, "unity-invalid-reference")
    return value


def _validate(path: str, doc: dict) -> None:
    if path.endswith(".asmref"):
        if doc.keys() != {"reference"}:
            raise LayerInputReadError(path, "unity-asmref-fields")
        _identity(path, doc["reference"])
        return

    name = doc.get("name")
    if not isinstance(name, str) or not assembly_name(name):
        raise LayerInputReadError(path, "unity-invalid-name")
    if doc.keys() - _FIELDS or not isinstance(doc.get("rootNamespace", ""), str):
        raise LayerInputReadError(path, "unity-asmdef-fields")
    for key in _BOOLS:
        if key in doc and not isinstance(doc[key], bool):
            raise LayerInputReadError(path, "unity-boolean", key)

    count = 0
    for key, items in doc.items():
        if key not in _LISTS and key != "versionDefines":
            continue
        if not isinstance(items, list):
            raise LayerInputReadError(path, "unity-array", key)
        count += len(items)
        if count > _MAX_ENTRIES:
            raise LayerInputReadError(path, "unity-entry-cap", fatal=True)
        if key == "versionDefines":
            for row in items:
                if (not isinstance(row, dict) or row.keys() != {"name", "expression", "define"}
                        or not all(isinstance(v, str) for v in row.values())):
                    raise LayerInputReadError(path, "unity-version-define")
            continue
        if not all(isinstance(v, str) and v.strip() for v in items):
            raise LayerInputReadError(path, "unity-invalid-entry", key)
        unique = {_identity(path, v) for v in items} if key == "references" else set(items)
        if len(unique) != len(items):
            raise LayerInputReadError(path, "unity-duplicate-entry", key)

    if doc.get("includePlatforms") and doc.get("excludePlatforms"):
        raise LayerInputReadError(path, "unity-platform-conflict")
    if doc.get("optionalUnityReferences", []) not in ([], ["TestAssemblies"]):
        raise LayerInputReadError(path, "unity-optional-references")
    for dll in doc.get("precompiledReferences", ()):
        if not doc.get("overrideReferences") or not dll_name(dll):
            raise LayerInputReadError(path, "unity-precompiled-references")
        if len(dll.encode()) > MAX_OPERAND_BYTES:
            raise LayerInputReadError(path, "operand-byte-limit", fatal=True)


def _proofs(doc: dict) -> frozenset[str]:
    proven = set()
    if doc.get("includePlatforms") == ["Editor"]:
        proven.add("editor")
    if doc.get("optionalUnityReferences") or any(
        c.strip() == "UNITY_INCLUDE_TESTS" for c in doc.get("defineConstraints", ())
    ):
        proven.add("tests")
    return frozenset(proven) or _RUNTIME


def _assembly_roles(name: str, source: frozenset[str]) -> Roles:
    components = name.split(".")
    dest = set(source)
    if "Editor" in components:
        dest.add("editor")
    if "Tests" in components or name.endswith("Tests"):
        dest.add("tests")
    return Roles(source, frozenset(dest))


def _member_roles(dirs: list[str], assembly: Roles) -> Roles:
    dest = assembly.destination
    if "Editor" in dirs:
        dest = dest | {"editor"}
    if "Tests" in dirs:
        dest = dest | {"tests"}
    return Roles(assembly.source, dest)


@dataclass(slots=True)
class _Marker:
    values: list[_Value]
    owner: str
    roles: Roles


class _Project:
    """Invocation-local providers and owning regions. Resolve only after all providers are known."""

    def __init__(self, ctx: EngineContext):
        self.ctx = ctx
        self.markers: dict[str, _Marker] = {}
        self.regions: dict[str, str] = {}
        self.names: dict[str, str] = {}
        self.guids: dict[str, str] = {}
        self.external = {name: name for name in _BUILTINS}
        for assembly in ctx.options.csharp.external_assemblies:
            self.external[assembly.name] = assembly.name
            if assembly.guid:
                self.external["GUID:" + assembly.guid.lower()] = assembly.name

    def load(self, paths: list[str]) -> None:
        folded = set()
        for path, text in _read_metadata(self.ctx, paths):
            if path.endswith(".meta"):
                guid = _guid(path, text)
                provider = path.removesuffix(".meta")
                if provider in self.ctx.paths:
                    if guid in self.guids:
                        raise LayerInputReadError(path, "unity-duplicate-guid", self.guids[guid])
                    self.guids[guid] = provider
                continue
            doc, values = _parse(self.ctx, path, text)
            if path == _MANIFEST:
                _packages(self.ctx, doc)
                continue
            _validate(path, doc)
            directory = posixpath.dirname(path)
            if directory in self.regions:
                raise LayerInputReadError(path, "unity-multiple-markers", self.regions[directory])
            self.ctx.charge("state")
            self.regions[directory] = path
            if path.endswith(".asmdef"):
                name = doc["name"]
                key = _fold(name)
                if key in folded:
                    raise LayerInputReadError(path, "unity-duplicate-name")
                folded.add(key)
                self.names[name] = path
                roles = _member_roles(directory.split("/"), _assembly_roles(name, _proofs(doc)))
            else:
                # '?' is forbidden in assembly names. Separate unknown regions even for equal operands.
                name = "?" + path
                roles = Roles(_RUNTIME, _RUNTIME | _SENSITIVE)
            self.markers[path] = _Marker(values, name, roles)

    def _resolve(self, path: str, value: _Value) -> LayerCandidate:
        self.ctx.charge("probe")
        if value.form == "cs-dll":
            key = "dll:" + value.operand
            return external_candidate(key) if key in self.external else UNKNOWN

        key = _identity(path, value.operand)
        target = self.guids.get(key[5:]) if key.startswith("GUID:") else self.names.get(key)
        if target is not None:
            if target == path:
                raise LayerInputReadError(path, "unity-self-reference", self.markers[path].owner)
            if value.form == "cs-asmref":
                marker, provider = self.markers[path], self.markers[target]
                marker.owner = provider.owner
                marker.roles = _member_roles(path.split("/")[:-1], provider.roles)
            return path_candidate(target, self.ctx.eligible)
        if key in self.external:
            name = self.external[key]
            if value.form == "cs-asmref":
                marker = self.markers[path]
                marker.owner = name
                marker.roles = _member_roles(path.split("/")[:-1], _assembly_roles(name, _RUNTIME))
            return external_candidate("asm:" + name)
        return UNKNOWN

    def references(self) -> tuple[LayerRef, ...]:
        refs = []
        edges = {}
        for path, marker in self.markers.items():
            neighbors = set()
            for value in marker.values:
                candidate = self._resolve(path, value)
                if value.form == "cs-assembly" and candidate.kind == "path":
                    neighbors.add(self.markers[candidate.target].owner)
                site = LayerSite(path, value.line, value.offset, value.form, marker.owner)
                refs.append(LayerRef("csharp", path, site, value.operand, (candidate,)))
            if neighbors:
                edges[marker.owner] = tuple(sorted(neighbors))
        graph = PackageGraph("unity", "csharp", tuple(self.names), edges)
        cycles = compute_sccs(graph).sccs
        if cycles:
            first = cycles[0]
            raise LayerInputReadError(self.names[first[0]], "unity-assembly-cycle", ascii(first))
        return tuple(refs)

    def _region(self, directory: str) -> _Marker | None:
        while directory:
            self.ctx.charge("probe")
            if directory in self.regions:
                return self.markers[self.regions[directory]]
            directory = posixpath.dirname(directory)
        return None

    def build(self, scripts: list[str]) -> UnityIndex:
        refs = self.references()
        owners = {p: marker.owner for p, marker in self.markers.items()}
        roles = {p: marker.roles for p, marker in self.markers.items()}
        notices = []
        for path in scripts:
            directory = posixpath.dirname(path)
            dirs = directory.split("/")
            marker = self._region(directory)
            if marker:
                owner = marker.owner
                role = _member_roles(dirs, marker.roles)
                if (role.destination - role.source) & _SENSITIVE:
                    notices.append(f"Unity explicit membership mismatch {path!r} in {owner[:128]!r}")
            else:
                editor = "Editor" in dirs
                owner = "Assembly-CSharp-Editor" if editor else "Assembly-CSharp"
                source = frozenset({"editor" if editor else "runtime", "default"})
                role = _member_roles(dirs, Roles(source, source))
                notices.append(f"Unity default ownership {path!r} in {owner}")
                if len(dirs) > 1 and dirs[0] == "Assets" and dirs[1] in _FIRST_PASS:
                    notices.append(f"Unity legacy first-pass folder {path!r}")
            owners[path] = owner
            roles[path] = role
        return UnityIndex(owners, roles, self.names, self.guids, refs, tuple(notices))


def unity_index(ctx: EngineContext) -> UnityIndex:
    """Build a complete Unity index from paths and descriptor bytes only."""
    scripts, metadata = _inventory(ctx)
    project = _Project(ctx)
    project.load(metadata)
    return project.build(scripts)


def role_losses(
    before: UnityIndex, after: UnityIndex, pairs: Mapping[str, str], *,
    extra_source: frozenset[str] = frozenset(), extra_dest: frozenset[str] = frozenset(),
) -> tuple[tuple[str, str, tuple[str, ...], tuple[str, ...]], ...]:
    """Compare surviving members independently of permission transport or script content."""
    protected_source = _RUNTIME | extra_source
    protected_dest = _SENSITIVE | extra_dest
    destinations = Counter(pairs.values())
    rows = []
    for old, prior in sorted(before.roles.items()):
        new = old
        if old not in after.roles:
            new = pairs.get(old)
            if new not in after.roles or new in before.roles or destinations[new] != 1:
                continue
        current = after.roles[new]
        source = tuple(sorted((prior.source - current.source) & protected_source))
        dest = tuple(sorted((prior.destination - current.destination) & protected_dest))
        if source or dest:
            rows.append((old, new, source, dest))
    return tuple(rows)
