"""Bounded Cargo.lock v4 records and explicit dependency transitions."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
import json
import re
import tomllib
from types import MappingProxyType

from goodfence.lockfile_config import CargoLockPolicy
from goodfence.model import Finding

MAX_LOCKFILE_BYTES = 4 * 1024**2
MAX_LOCKFILE_TOTAL_BYTES = 16 * 1024**2
MAX_LOCKFILE_PACKAGES = 16_384
MAX_LOCKFILE_DEP_ENTRIES = 131_072
MAX_LOCKFILE_NAME_BYTES = 256
MAX_LOCKFILE_VERSION_BYTES = 256
MAX_LOCKFILE_SOURCE_BYTES = 8_192
MAX_LOCKFILE_DEP_BYTES = 8_192
MAX_LOCKFILE_FINDINGS = 4_096
MAX_LOCKFILE_VALUE_NESTING = 1
MAX_LOCKFILE_TABLE_DEPTH = 2

_PREFIX = "goodfence-lockfile-"
_TRANSITIONS = {
    "add": ("package-added", "allow_new_packages"),
    "version": ("version-changed", "allow_version_change"),
    "source": ("source-changed", "allow_source_change"),
    "checksum": ("checksum-changed", "allow_checksum_change"),
    "edge": ("dep-added", "allow_dep_edge_add"),
}
CARGO_RULES = frozenset(
    [_PREFIX + suffix for suffix, _ in _TRANSITIONS.values()]
    + [_PREFIX + suffix for suffix in ("unsupported-version", "missing", "malformed", "limit")]
)

NAME = r"[A-Za-z0-9_][A-Za-z0-9_-]*"
N = r"(?:0|[1-9][0-9]*)"
I = rf"(?:{N}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION = (
    rf"{N}\.{N}\.{N}"
    rf"(?:-{I}(?:\.{I})*)?"
    rf"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
CHECKSUM = r"[0-9a-f]{64}"
HOST = r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*(?::[0-9]{1,5})?"
URL_PART = r"(?:[A-Za-z0-9._~!$&'*,+/=:@;-]|%[0-9A-Fa-f]{2})+"
WEB = rf"https?://{HOST}/{URL_PART}"
FILE = rf"file:///{URL_PART}"
REGISTRY = rf"(?:registry\+(?:{WEB}|{FILE})|sparse\+{WEB})"
GIT_LOOKUP = (
    rf"git\+(?:{WEB}|{FILE}|(?:git|ssh)://(?:git@)?{HOST}/{URL_PART})"
    rf"(?:\?(?:branch|tag|rev)={URL_PART})?"
)
GIT_PRECISE = r"(?:[0-9a-f]{40}|[0-9a-f]{64})"
SOURCE = rf"(?:{REGISTRY}|{GIT_LOOKUP}#{GIT_PRECISE})"
DEP_SOURCE = rf"(?:{REGISTRY}|{GIT_LOOKUP})"

_name = re.compile(NAME, re.ASCII).fullmatch
_version = re.compile(VERSION, re.ASCII).fullmatch
_source = re.compile(SOURCE, re.ASCII).fullmatch
_checksum = re.compile(CHECKSUM, re.ASCII).fullmatch
_dependency = re.compile(rf"({NAME})(?: ({VERSION})(?: \(({DEP_SOURCE})\))?)?", re.ASCII).fullmatch

PackageKey = tuple[str, str, str | None]
Edge = tuple[PackageKey, PackageKey]


@dataclass(frozen=True, slots=True)
class CargoRecord:
    key: PackageKey
    checksum: str | None
    dependencies: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CargoGraph:
    packages: Mapping[PackageKey, CargoRecord]
    unused: Mapping[PackageKey, CargoRecord]
    edges: frozenset[Edge]


class CargoInputError(ValueError):
    rule: str
    reason: str

    def __init__(self, rule: str, reason: str):
        self.rule = _PREFIX + rule.removeprefix(_PREFIX)
        self.reason = reason
        super().__init__(f"{self.rule} ({reason})")


def _bad(reason):
    raise CargoInputError("malformed", reason)


def _limit(budget):
    raise CargoInputError("limit", budget)


_FIELDS = {"name", "version", "source", "checksum", "dependencies"}
_PATCH_FIELDS = _FIELDS - {"dependencies"}
# Runs of ordinary characters and single escape pairs are disjoint. Never let a
# quoted comment marker, closing bracket or fake header affect the counters.
_BASIC = r'"(?:[^"\\\r\n]++|\\[^\r\n])*+"'
_STRING = _BASIC + r"|'[^'\r\n]*+'"
_END = r"[ \t]*(?:#[^\n]*)?(?:\n|\Z)"
_assign = re.compile(r"([a-z]+)[ \t]*=[ \t]*").match
_scalar = re.compile(rf"(?:{_STRING})" + _END).match
_integer = re.compile(r"[+-]?[0-9][A-Za-z0-9_]*" + _END).match
_gap = re.compile(r"(?:[ \t\n]++|#[^\n]*)*+").match
_element = re.compile(rf"(?:{_STRING})").match
_end = re.compile(_END).match
_package_header = re.compile(r"\[\[[ \t]*package[ \t]*\]\]").fullmatch
_unused_header = re.compile(r"\[\[[ \t]*patch[ \t]*\.[ \t]*unused[ \t]*\]\]").fullmatch
_patch_header = re.compile(r"\[[ \t]*patch[ \t]*\]").fullmatch
# Recognize complete, fixed-order records in Cargo's own layout in one pass.
# Other layouts use the field scanner below. Neither path decodes strings.
_plain = r'"[^"\\\r\n]*+"'
_generated = re.compile(
    rf'\[\[package\]\]\nname = {_plain}\nversion = {_plain}\n'
    rf'(?:source = {_plain}\n)?(?:checksum = {_plain}\n)?'
    rf'(?:dependencies = \[\n((?: {_plain},\n)*+)\]\n)?'
    r'\n*+(?=\[|\Z)'
).match


def _array(text, pos, count):
    while True:
        pos = _gap(text, pos).end()
        if text.startswith("]", pos):
            end = _end(text, pos + 1)
            if not end:
                _bad("toml")
            return end.end(), count
        if text.startswith("[", pos):
            _limit("nesting")
        item = _element(text, pos)
        if not item:
            _bad("dependency")
        count += 1
        if count > MAX_LOCKFILE_DEP_ENTRIES:
            _limit("dependencies")
        pos = _gap(text, item.end()).end()
        if text.startswith(",", pos):
            pos += 1
        elif not text.startswith("]", pos):
            _bad("toml")


def _preflight(text):
    pos = packages = deps = 0
    allowed = {"version"}
    seen = set()
    while (pos := _gap(text, pos).end()) < len(text):
        if text[pos] == "[":
            record = _generated(text, pos)
            if record:
                packages += 1
                if packages > MAX_LOCKFILE_PACKAGES:
                    _limit("packages")
                if record.start(1) >= 0:
                    deps += text.count("\n", *record.span(1))
                    if deps > MAX_LOCKFILE_DEP_ENTRIES:
                        _limit("dependencies")
                pos = record.end()
                continue
            close = text.find("\n", pos)
            line = text[pos:close if close >= 0 else len(text)].partition("#")[0].strip(" \t")
            if line.count(".") >= MAX_LOCKFILE_TABLE_DEPTH:
                _limit("nesting")
            if _patch_header(line):
                allowed = set()
            elif _package_header(line) or _unused_header(line):
                packages += 1
                if packages > MAX_LOCKFILE_PACKAGES:
                    _limit("packages")
                allowed = _PATCH_FIELDS if "." in line else _FIELDS
            else:
                _bad("profile")
            seen.clear()
            pos += len(line)
            continue
        assignment = _assign(text, pos)
        if not assignment:
            _bad("profile")
        field = assignment[1]
        if field not in allowed:
            _bad("patch" if allowed is _PATCH_FIELDS else "profile")
        if field in seen:
            _bad("toml")
        seen.add(field)
        pos = assignment.end()
        if text.startswith("[", pos):
            pos, deps = _array(text, pos + 1, deps)
            if field != "dependencies":
                _bad("header" if not packages else field)
        elif field == "dependencies":
            _bad("dependency")
        else:
            root = not packages
            value = (_integer if root else _scalar)(text, pos)
            if not value:
                _bad("header" if root else field)
            pos = value.end()


def _bounded(value, maximum, reason):
    if not isinstance(value, str):
        _bad(reason)
    if len(value.encode()) > maximum:
        _limit("field-bytes")
    return value


def _numbers(version):
    return tuple(map(int, version.partition("-")[0].partition("+")[0].split(".")))


def _catalog(rows, unused):
    result = {}
    sources = set()
    count = 0
    allowed = _PATCH_FIELDS if unused else _FIELDS
    for row in rows:
        if not isinstance(row, dict) or not allowed.issuperset(row):
            _bad("patch" if unused else "package")
        name = _bounded(row.get("name"), MAX_LOCKFILE_NAME_BYTES, "name")
        version = _bounded(row.get("version"), MAX_LOCKFILE_VERSION_BYTES, "version")
        if not _name(name):
            _bad("name")
        if not _version(version) or max(_numbers(version)) >= 1 << 64:
            _bad("version")
        source = row.get("source")
        if "source" in row:
            _bounded(source, MAX_LOCKFILE_SOURCE_BYTES, "source")
            if source not in sources:
                if not _source(source):
                    _bad("source")
                sources.add(source)
        checksum = row.get("checksum")
        if "checksum" in row and (not isinstance(checksum, str) or len(checksum) != 64 or not _checksum(checksum)):
            _bad("checksum")
        deps = row.get("dependencies", [])
        if not isinstance(deps, list):
            _bad("dependency")
        count += len(deps)
        if count > MAX_LOCKFILE_DEP_ENTRIES:
            _limit("dependencies")
        for dep in deps:
            _bounded(dep, MAX_LOCKFILE_DEP_BYTES, "dependency")
        if len(set(deps)) != len(deps):
            _bad("duplicate-dependency")
        key = name, version, source
        if key in result:
            _bad("duplicate-key")
        result[key] = CargoRecord(key, checksum, tuple(sorted(deps)))
    return MappingProxyType(result)


def dependency_source(source):
    if source is not None and source.startswith("git+"):
        return source.rsplit("#", 1)[0]
    return source


def _unique(bucket):
    if not bucket:
        _bad("unresolved-dependency")
    if len(bucket) != 1:
        _bad("ambiguous-dependency")
    return next(iter(bucket))


def _edges(packages):
    versions = defaultdict(set)
    buckets = defaultdict(list)
    qualified = defaultdict(list)
    for key in packages:
        name, version, source = key
        versions[name].add(version)
        buckets[name, version].append(key)
        qualified[name, version, dependency_source(source)].append(key)

    edges = set()
    for parent, record in packages.items():
        for dep in record.dependencies:
            match = _dependency(dep)
            if not match:
                _bad("dependency")
            name, version, source = match.groups()
            if version is None:
                version = _unique(versions.get(name))
            if source is not None:
                child = _unique(qualified.get((name, version, source)))
            elif (path := (name, version, None)) in packages:
                child = path
            else:
                child = _unique(buckets.get((name, version)))
            edge = parent, child
            if edge in edges:
                _bad("duplicate-dependency")
            edges.add(edge)
    return frozenset(edges)


def _decode(raw):
    text = raw.decode().replace("\r\n", "\n")
    _preflight(text)
    doc = tomllib.loads(text)
    if set(doc) - {"version", "package", "patch"}:
        _bad("profile")
    if type(doc.get("version")) is not int:
        _bad("header")
    if doc["version"] != 4:
        raise CargoInputError("unsupported-version", "version")
    active = doc.get("package")
    if not isinstance(active, list) or not active:
        _bad("package")
    patch = doc.get("patch", {})
    if not isinstance(patch, dict) or set(patch) - {"unused"}:
        _bad("patch")
    unused = patch.get("unused", [])
    if not isinstance(unused, list):
        _bad("patch")
    if len(active) + len(unused) > MAX_LOCKFILE_PACKAGES:
        _limit("packages")
    packages = _catalog(active, False)
    patches = _catalog(unused, True)
    return CargoGraph(packages, patches, _edges(packages))


def parse_cargo_lock(raw: bytes) -> CargoGraph:
    if len(raw) > MAX_LOCKFILE_BYTES:
        _limit("bytes")
    try:
        return _decode(raw)
    except CargoInputError:
        raise
    except UnicodeDecodeError:
        _bad("utf8")
    except RecursionError:
        _bad("recursion")
    except (MemoryError, OverflowError):
        _limit("decode-resource")
    except ValueError:
        _bad("toml")


def key_order(key):
    name, version, source = key
    return name, version, source is not None, source or ""


def canonical(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def cargo_input_finding(path: str, side: str, error: CargoInputError) -> Finding:
    kind = error.rule.removeprefix(_PREFIX)
    anchor = ["cargo/1", path, side]
    if kind in ("missing", "unsupported-version"):
        anchor.append("missing" if kind == "missing" else "version")
    else:
        anchor.extend([kind, error.reason])
    detail = f"Cannot validate {side} Cargo.lock ({error.reason})."
    if side == "base" and kind == "missing":
        detail += " Synchronize the branch with the protected target."
    if kind == "unsupported-version":
        detail += " Only version 4 is read: write the lockfile anew with Cargo 1.83 or later, or turn off [lockfiles.cargo]."
    return Finding(
        "HARD FAIL", error.rule, path, 1, "Cargo.lock",
        "bounded Cargo.lock v4", f"{side} {kind}", detail, canonical(anchor),
    )


def _symbol(key):
    name, version, source = key
    label = "path"
    if source is not None:
        digest = sha256(source.encode()).hexdigest()[:12]
        label = source.partition("+")[0] + ":" + digest
    return f"{name}@{version} ({label})"


def _track(key):
    major, minor, patch = _numbers(key[1])
    if major:
        return major,
    if minor:
        return 0, minor
    return 0, 0, patch


def _groups(keys, project):
    buckets = defaultdict(set)
    for key in keys:
        buckets[project(key)].add(key)
    return buckets


def _competing(left, right):
    # Stable keys have already gone, so two hits imply different counterparts.
    versions = {key[1] for key in right}
    sources = {key[2] for key in right}
    return any(key[1] in versions and key[2] in sources for key in left)


def _replacements(old, new):
    """Consume only simultaneous singleton pairs. Leave all ambiguity intact."""
    if _competing(old, new) or _competing(new, old):
        return {}
    pairs = {}
    for project in (
        lambda k: (k[2], _track(k)),
        lambda k: k[2],
        lambda k: k[1],
        lambda k: k[0],
    ):
        if not old or not new:
            break
        left = _groups(old, project)
        right = _groups(new, project)
        for bucket in left.keys() & right.keys():
            if len(left[bucket]) == len(right[bucket]) == 1:
                previous, = left[bucket]
                current, = right[bucket]
                pairs[previous] = current
                old.remove(previous)
                new.remove(current)
    return pairs


class _Overflow(Exception):
    pass


class _Comparison:
    def __init__(self, path, policy, maximum):
        self.path = path
        self.policy = policy
        self.maximum = maximum
        self.findings = []

    def require(self, action, anchor, key, detail="", *, symbol=None):
        suffix, permission = _TRANSITIONS[action]
        if getattr(self.policy, permission):
            return
        if len(self.findings) >= self.maximum:
            raise _Overflow
        self.findings.append(Finding(
            "HARD FAIL", _PREFIX + suffix, self.path, 1, symbol or _symbol(key),
            f"{permission} = true", f"{permission} = false",
            detail or f"Cargo {suffix.replace('-', ' ')}.",
            canonical(["cargo/1", self.path, *anchor]),
        ))

    def catalog(self, catalog, before, after):
        stable = before.keys() & after.keys()
        successors = {k: k for k in stable}
        changed = [k for k in stable if before[k].checksum != after[k].checksum]
        for key in sorted(changed, key=key_order):
            self.require("checksum", [catalog, "A", "checksum", key], key)

        old = _groups(before.keys() - stable, lambda k: k[0])
        new = _groups(after.keys() - stable, lambda k: k[0])
        if not new:
            return successors
        original = _groups(before, lambda k: k[0])
        for name in sorted(old.keys() & new.keys()):
            pairs = _replacements(old[name], new[name])
            successors.update(pairs)
            for previous in sorted(pairs, key=key_order):
                current = pairs[previous]
                for action, needed in (
                    ("version", previous[1] != current[1]),
                    ("source", previous[2] != current[2]),
                    ("checksum", before[previous].checksum is not None and after[current].checksum is None),
                ):
                    if needed:
                        anchor = [catalog, "B", action, previous, current]
                        self.require(action, anchor, current, f"Replaces {_symbol(previous)}.")

        for name in sorted(new):
            if new[name] and not old[name]:
                self.additions(catalog, original[name], new[name])
        for name in sorted(new):
            if new[name] and old[name]:
                self.ambiguous(catalog, name, old[name], new[name], before, after)
        return successors

    def additions(self, catalog, original, added):
        versions = {k[1] for k in original}
        sources = {k[2] for k in original}
        for key in sorted(added, key=key_order):
            self.require("add", [catalog, "C", "add", key], key)
            if original:
                novel_version = key[1] not in versions
                novel_source = key[2] not in sources
                if novel_version or not novel_source:
                    self.require("version", [catalog, "C", "version", key], key)
                if novel_source or not novel_version:
                    self.require("source", [catalog, "C", "source", key], key)

    def ambiguous(self, catalog, name, old, new, before, after):
        added = sorted(new, key=key_order)
        identity = canonical([catalog, name, sorted(old, key=key_order), added])
        group = sha256(identity.encode("ascii")).hexdigest()
        detail = f"Ambiguous {name} group {group[:12]} with {len(old)} old and {len(new)} new records."
        for key in added:
            self.require("add", [catalog, "D", "add", group, key], key, detail)

        old_some = sum(before[k].checksum is not None for k in old)
        new_some = sum(after[k].checksum is not None for k in new)
        loss = max(0, old_some - new_some - max(0, len(old) - len(new)))
        keys = old | new
        for action, needed in (
            ("version", len({k[1] for k in keys}) > 1),
            ("source", len({k[2] for k in keys}) > 1),
            ("checksum", loss > 0),
        ):
            if needed:
                self.require(action, [catalog, "D", action, group], None, detail, symbol=name)

    def compare(self, before, after):
        successor = self.catalog("package", before.packages, after.packages)
        self.catalog("patch.unused", before.unused, after.unused)
        if self.policy.allow_dep_edge_add:
            return
        carried = {
            (successor[parent], successor[child])
            for parent, child in before.edges
            if parent in successor and child in successor
        }
        added = after.edges - carried
        for parent, child in sorted(added, key=lambda e: (key_order(e[0]), key_order(e[1]))):
            self.require("edge", ["E", parent, child], parent, f"New dependency on {_symbol(child)}.")


def compare_cargo_locks(
    path: str,
    before: CargoGraph,
    after: CargoGraph,
    policy: CargoLockPolicy,
    *,
    max_findings: int = MAX_LOCKFILE_FINDINGS,
) -> tuple[Finding, ...]:
    """Compare a monitored pair within the invocation's remaining finding budget."""
    comparison = _Comparison(path, policy, min(MAX_LOCKFILE_FINDINGS, max_findings))
    try:
        comparison.compare(before, after)
    except _Overflow:
        error = CargoInputError("limit", "findings")
        comparison.findings[-1:] = [cargo_input_finding(path, "comparison", error)]
    return tuple(comparison.findings)
