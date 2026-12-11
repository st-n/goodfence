"""Bounded, snapshot-only metadata readers for layer frontends."""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from goodfence.config import matches_any_glob
from goodfence.model import (
    LayerCandidate, LayerInputError, LayerRef, LayerRule, LayerSink, LayerSite, ManifestIndex,
)

_MAX_MANIFEST = 1 << 20
_MAX_INPUT = 128 << 20
_MAX_ENTRIES = 100_000
_MAX_DEPTH = 64
_MAX_EXTENDS = 8
_MAX_CANDIDATES = 256
_MAX_OPERAND = 8192
_DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies", "build_dependencies")
_CARGO_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*")
UNKNOWN = LayerCandidate("unresolved", "", "unresolved", "")
LOCAL_UNKNOWN_PATH = LayerCandidate("unresolved", "", "local_unknown_path", "")


def _cargo_layouts(files: dict[str, str]) -> dict[str, dict[str, str]]:
    """Map manifest directories to their explicit target paths."""
    layouts: dict[str, dict[str, str]] = {}
    for rel, src in files.items():
        if posixpath.basename(rel) != "Cargo.toml":
            continue
        targets: dict[str, str] = {}
        layouts[posixpath.dirname(rel)] = targets
        try:
            manifest = tomllib.loads(src)
        except (tomllib.TOMLDecodeError, RecursionError):
            continue
        lib = manifest.get("lib")
        if isinstance(lib, dict) and isinstance(path := lib.get("path"), str) and path:
            targets["lib"] = posixpath.normpath(path)
        bins = manifest.get("bin")
        if isinstance(bins, list):
            for bin_target in bins:
                if not isinstance(bin_target, dict) or not isinstance(path := bin_target.get("path"), str) or not path:
                    continue
                name = bin_target.get("name")
                tag = name if isinstance(name, str) and name else Path(path).stem
                targets[f"bin/{tag}"] = posixpath.normpath(path)
    return layouts


def _cargo_roots(file_toks: Mapping[str, object], targets: dict[str, str]) -> list[tuple[str, str]]:
    """Discovers every independent Cargo target root (`lib.rs`, `main.rs`, `bin/*.rs`, `bin/*/main.rs`)."""
    prefix = "src/" if targets else ""
    explicit_paths = set(targets.values())
    inferred = [("lib", prefix + "lib.rs"), ("main", prefix + "main.rs")]
    for path in sorted(file_toks):
        if not path.startswith(prefix):
            continue
        rel = path.removeprefix(prefix)
        parts = rel.split("/")
        if len(parts) == 2 and parts[0] == "bin" and parts[1].endswith(".rs"):
            inferred.append((f"bin/{parts[1][:-3]}", path))
        elif len(parts) == 3 and parts[0] == "bin" and parts[2] == "main.rs":
            inferred.append((f"bin/{parts[1]}", path))
    roots = [(tag, path) for tag, path in targets.items() if path in file_toks]
    roots.extend(
        (tag, path) for tag, path in inferred
        if path in file_toks and tag not in targets and path not in explicit_paths
    )
    return roots


def _cargo_targets(
    crate: str, file_toks: Mapping[str, object], targets: dict[str, str],
) -> Iterator[tuple[str, str]]:
    """Walks every Cargo root independently (`lib.rs`, `main.rs`, `src/bin/**`) so `lib.rs` never shadows binary cycles."""
    roots = _cargo_roots(file_toks, targets)
    multi = len(roots) > 1
    for rtag, rfile in roots:
        if not multi or rtag == "lib":
            pkg_key = f"rust:{crate}"
        else:
            pkg_key = f"rust:{crate}::{rtag}"
        yield pkg_key, rfile


def compact_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def frontend_index(files: Mapping[str, str], sink: LayerSink, lang: str,
                   index: ManifestIndex | None) -> ManifestIndex:
    if index is None:
        rule = LayerRule("", (lang,), ("**",), (), (), (), True, "")
        index = build_manifest_index(tuple(files), lambda path: files[path].encode(), (rule,))
        for error in index.input_errors:
            sink.record_error(error)
    return index


def snapshot_context(index: ManifestIndex) -> Mapping[str, object]:
    # The empty path cannot name a tsconfig. Keep the snapshot data in one
    # reserved entry so the frozen ManifestIndex requires no process-global cache.
    return index.jsts_tsconfigs.get("", {})


def snapshot_paths(index: ManifestIndex | None, files: Mapping[str, object]) -> frozenset[str]:
    if index is not None and "paths" in (context := snapshot_context(index)):
        return context["paths"]
    return frozenset(files)


def source_rules(index: ManifestIndex | None, lang: str) -> tuple[LayerRule, ...] | None:
    if index is None or "" not in index.jsts_tsconfigs:
        return None
    return tuple(rule for rule in snapshot_context(index)["rules"] if lang in rule.langs)


def selected(path: str, rule: LayerRule) -> bool:
    return matches_any_glob(path, rule.from_globs) and not matches_any_glob(path, rule.except_from)


def guarded(path: str, rules: Sequence[LayerRule] | None) -> bool:
    return rules is None or any(selected(path, rule) for rule in rules)


def local_path(directory: str, operand: str) -> str | None:
    if (not operand or operand.startswith("/") or "\\" in operand
            or re.match(r"^[A-Za-z]:", operand) or any(ord(c) < 32 for c in operand)):
        return None
    path = posixpath.normpath(posixpath.join(directory, operand))
    return None if path == ".." or path.startswith("../") else path


def path_candidate(path: str, eligible: Mapping[str, object]) -> LayerCandidate:
    return LayerCandidate("path", path, "path" if path in eligible else "excluded_path", path)


def external_candidate(name: str) -> LayerCandidate:
    return LayerCandidate("external", name, "external", name)


def emit(
    sink: LayerSink, lang: str, path: str, line: int, offset: int, form: str, operand: str,
    candidates: Sequence[LayerCandidate], provenance: str = "", *,
    is_dev: bool = False, is_build: bool = False, target_scope: str = "",
) -> None:
    if len(candidates) > _MAX_CANDIDATES or len(operand.encode("utf-8", errors="surrogatepass")) > _MAX_OPERAND:
        cause = "layer-candidate-cap" if len(candidates) > _MAX_CANDIDATES else "layer-operand-cap"
        sink.record_error(LayerInputError("", lang, path, cause, line))
        return
    unique = tuple(sorted(set(candidates or (UNKNOWN,)), key=lambda c: (c.kind, c.target, c.owner_kind, c.owner)))
    for candidate in unique:
        if candidate.kind != "unresolved":
            sink.note_owner(lang, candidate.owner_kind, candidate.owner)
    sink.record(LayerRef(lang, path, LayerSite(path, line, offset, form, provenance), operand, unique,
                         is_dev=is_dev, is_build=is_build, target_scope=target_scope))


class _MetadataError(ValueError):
    def __init__(self, cause: str, line: int | None = None) -> None:
        self.cause = cause
        self.line = line


class _Reader:
    def __init__(self, read_bytes: Callable[[str], bytes]) -> None:
        self.read_bytes = read_bytes
        self.reads: dict[str, int] = {}
        self.errors: list[LayerInputError] = []
        self.total = 0

    def error(self, lang: str, path: str, cause: str, line: int | None = None, detail: str = "") -> None:
        self.errors.append(LayerInputError("", lang, path, cause, line, detail))

    def parse(self, lang: str, path: str, parser: Callable[[str], object]) -> object:
        try:
            if self.total > _MAX_INPUT:
                raise _MetadataError("layer-input-byte-cap")
            try:
                raw = self.read_bytes(path)
            except (OSError, ValueError) as exc:
                raise _MetadataError(getattr(exc, "cause", "manifest-read")) from exc
            self.reads[path] = len(raw)
            self.total += len(raw)
            if self.total > _MAX_INPUT:
                raise _MetadataError("layer-input-byte-cap")
            if len(raw) > _MAX_MANIFEST:
                raise _MetadataError("manifest-byte-cap")
            return parser(raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n"))
        except _MetadataError as exc:
            self.error(lang, path, exc.cause, exc.line)
        except UnicodeError:
            self.error(lang, path, "manifest-decode")
        except RecursionError:
            self.error(lang, path, "manifest-depth-cap")
        except ValueError as exc:
            line = getattr(exc, "lineno", None)
            if line is None and (match := re.search(r"\(at line (\d+), column \d+\)$", str(exc))):
                line = int(match[1])
            self.error(lang, path, "manifest-syntax", line)
        return None


# Consume complete values so comments, multiline strings and inline tables
# cannot masquerade as dependency assignments at the start of a line.
_TOML_TOKEN = re.compile(
    r'(?P<string>"""(?:\\[\s\S]|"{1,2}(?!")|[^"\\])*"{3,5}|'
    r"'''(?:'{1,2}(?!')|[^'])*'{3,5}|"
    r'"(?:\\.|[^"\\])*"|\x27[^\x27]*\x27)'
    r"|(?P<comment>\#[^\n]*)|(?P<word>[A-Za-z0-9_-]+)|(?P<punct>[^ \t])"
)


def _dep_context(keys: tuple[str, ...]) -> int:
    if keys and keys[0] in _DEP_TABLES:
        return 1
    if len(keys) >= 3 and keys[0] == "target" and keys[2] in _DEP_TABLES:
        return 3
    return 0


def _cargo_locations(src: str) -> dict[tuple[str, ...], int]:
    """Locate the first alias token for each parsed Cargo declaration."""
    tokens = [m for m in _TOML_TOKEN.finditer(src) if m.lastgroup != "comment"]
    locations: dict[tuple[str, ...], int] = {}
    context: tuple[str, ...] = ()

    def key_at(i: int) -> tuple[list[str], list[int], int]:
        keys, offsets = [], []
        while i < len(tokens):
            token = tokens[i]
            raw = token[0]
            keys.append(tomllib.loads("x = " + raw)["x"] if token.lastgroup == "string" else raw)
            offsets.append(token.start())
            i += 1
            if i == len(tokens) or tokens[i][0] != ".":
                break
            i += 1
        return keys, offsets, i

    def note(prefix: tuple[str, ...], keys: list[str], offsets: list[int]) -> tuple[str, ...]:
        full = (*prefix, *keys)
        alias = _dep_context(full)
        if alias and len(prefix) <= alias < len(full):
            locations.setdefault(full[:alias + 1], offsets[alias - len(prefix)])
        return full

    def skip_value(i: int) -> int:
        depth = 0
        while i < len(tokens):
            raw = tokens[i][0]
            if not depth and raw in ("\n", ",", "}"):
                break
            depth += (raw in ("[", "{")) - (raw in ("]", "}"))
            if depth > _MAX_DEPTH:
                raise _MetadataError("manifest-depth-cap")
            i += 1
        return i

    def assignment(i: int, prefix: tuple[str, ...], depth: int = 0) -> int:
        if depth > _MAX_DEPTH:
            raise _MetadataError("manifest-depth-cap")
        keys, offsets, i = key_at(i)
        full = note(prefix, keys, offsets)
        i += 1  # '='
        # Only the target/selector/table hierarchy can introduce inline aliases.
        if i < len(tokens) and tokens[i][0] == "{" and (
            full[0] == "target" and len(full) <= 2 or len(full) == _dep_context(full)
        ):
            i += 1
            while i < len(tokens) and tokens[i][0] != "}":
                i = i + 1 if tokens[i][0] in (",", "\n") else assignment(i, full, depth + 1)
            return i + 1
        return skip_value(i)

    i = 0
    while i < len(tokens):
        raw = tokens[i][0]
        if raw == "\n":
            i += 1
        elif raw == "[":
            i += 1
            array = tokens[i][0] == "["
            keys, offsets, i = key_at(i + array)
            context = tuple(keys)
            if not array:
                note((), keys, offsets)
            i += 1 + array
        else:
            i = assignment(i, context)
    return locations


def _check_depth(value: object) -> None:
    stack = [(value, 0)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, (dict, list)):
            if depth >= _MAX_DEPTH:
                raise _MetadataError("manifest-depth-cap")
            children = value.values() if isinstance(value, dict) else value
            stack.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))


def _cargo_rows(doc: dict) -> dict[tuple[str, ...], object]:
    contexts = [((), doc)]
    target = doc.get("target", {})
    if not isinstance(target, dict) or any(not isinstance(table, dict) for table in target.values()):
        raise _MetadataError("cargo-dependency-table")
    contexts.extend((("target", name), table) for name, table in target.items())
    rows = {}
    for prefix, section in contexts:
        for kind in _DEP_TABLES:
            deps = section.get(kind, {})
            if not isinstance(deps, dict):
                raise _MetadataError("cargo-dependency-table")
            rows.update({(*prefix, kind, alias): dep for alias, dep in deps.items()})
    return rows


def _parse_cargo(src: str) -> dict:
    doc = tomllib.loads(src)
    _check_depth(doc)
    rows = _cargo_rows(doc)
    locations = _cargo_locations(src)
    if rows.keys() != locations.keys():
        raise _MetadataError("cargo-dependency-location")
    offsets = sorted(locations.values())
    lines, previous, line = {}, 0, 1
    for offset in offsets:
        line += src.count("\n", previous, offset)
        lines[offset] = line
        previous = offset
    for field in ("package", "project", "workspace"):
        if field in doc and not isinstance(doc[field], dict):
            raise _MetadataError("cargo-" + field)
    if "package" not in doc and "project" in doc:
        doc["package"] = doc["project"]
    if "package" in doc:
        name = doc["package"].get("name")
        if not isinstance(name, str) or not _CARGO_NAME.fullmatch(name):
            raise _MetadataError("cargo-package")
    declarations = []
    for key, dep in rows.items():
        section = doc["target"][key[1]] if len(key) > 2 else doc
        kind = key[-2]
        if "_" in kind and kind.replace("_", "-") in section:
            continue  # Cargo prefers the hyphenated table when both are present.
        declarations.append((key, dep, lines[locations[key]], locations[key]))
    return {"document": doc, "rows": declarations}


def _match_directory(directory: str, patterns: Sequence[str]) -> bool:
    return any(matches_any_glob(directory, (pattern.rstrip("/"),)) for pattern in patterns)


def _cargo_workspace(path: str, manifests: Mapping[str, dict]) -> str | None:
    doc = manifests[path]["document"]
    directory = posixpath.dirname(path)
    explicit = doc["package"].get("workspace")
    if explicit is not None:
        dest = local_path(directory, explicit) if isinstance(explicit, str) else None
        candidate = posixpath.normpath(posixpath.join(dest, "Cargo.toml")) if dest is not None else None
        if candidate not in manifests or "workspace" not in manifests[candidate]["document"]:
            raise _MetadataError("cargo-workspace")
        return candidate
    for parent in ancestors(directory):
        candidate = posixpath.join(parent, "Cargo.toml")
        workspace = manifests.get(candidate, {}).get("document", {}).get("workspace")
        if workspace is None:
            continue
        member = posixpath.relpath(directory or ".", parent or ".")
        members, exclude = workspace.get("members", []), workspace.get("exclude", [])
        if not all(isinstance(seq, list) and all(isinstance(p, str) for p in seq)
                   for seq in (members, exclude)):
            raise _MetadataError("cargo-workspace")
        if member == "." or (_match_directory(member, members) and not _match_directory(member, exclude)):
            return candidate
        # A path dependency under its workspace is also an implicit member.
        if not _match_directory(member, exclude) and path in manifests[candidate]["implicit_members"]:
            return candidate
        return None
    return None


def ancestors(directory: str):
    while directory:
        yield directory
        directory = posixpath.dirname(directory)
    yield ""


def _cargo_endpoint(
    declaring: str, alias: str, dep: object, manifests: Mapping[str, dict],
) -> tuple[str, str]:
    if (not isinstance(dep, (dict, str)) or not _CARGO_NAME.fullmatch(alias)
            or (isinstance(dep, dict) and not dep)):
        raise _MetadataError("cargo-dependency")
    if isinstance(dep, str):
        return "external", alias
    if any(field in dep and not isinstance(dep[field], str) for field in ("git", "registry", "version")):
        raise _MetadataError("cargo-dependency")
    name = dep.get("package", alias)
    if not isinstance(name, str) or not _CARGO_NAME.fullmatch(name):
        raise _MetadataError("cargo-dependency")
    if "path" not in dep:
        return "external", name
    operand = dep["path"]
    if not isinstance(operand, str) or not operand:
        raise _MetadataError("cargo-dependency-path")
    base = local_path(posixpath.dirname(declaring), operand)
    if base is None:
        return "unresolved", ""
    target = posixpath.normpath(posixpath.join(base, "Cargo.toml"))
    if target not in manifests:
        raise _MetadataError("cargo-path-manifest")
    if manifests[target]["document"].get("package", {}).get("name") != name:
        raise _MetadataError("cargo-package-identity")
    return "path", target


def _cargo_roots_strict(path: str, doc: dict, rust_by_directory: Mapping[str, list[str]],
                        paths: frozenset[str]) -> tuple[tuple[str, str], ...]:
    directory = posixpath.dirname(path)
    package = doc["package"]
    roots: dict[str, str | None] = {}
    lib = doc.get("lib", {})
    if not isinstance(lib, dict):
        raise _MetadataError("cargo-target")
    if "lib" in doc or package.get("autolib", True):
        lib_path = lib.get("path", "src/lib.rs")
        if not isinstance(lib_path, str) or not isinstance(lib.get("name", package["name"]), str):
            raise _MetadataError("cargo-target")
        roots["lib"] = local_path(directory, lib_path)
    build = package.get("build", "build.rs")
    if not isinstance(build, (bool, str)):
        raise _MetadataError("cargo-target")
    if build is not False:
        roots["build"] = local_path(directory, "build.rs" if build is True else build)
    for kind, folder in (("bin", "src/bin"), ("test", "tests"), ("bench", "benches"), ("example", "examples")):
        if kind == "bin" and package.get("autobins", True):
            roots["bin/" + package["name"]] = posixpath.join(directory, "src/main.rs")
        conventional = {}
        base = posixpath.join(directory, folder)
        for rel in rust_by_directory.get(base, ()):
            conventional[posixpath.basename(rel)[:-3]] = rel
        for rel in rust_by_directory.get(base + "/*", ()):
            conventional.setdefault(posixpath.basename(posixpath.dirname(rel)), rel)
        if package.get("auto" + kind + ("es" if kind == "bench" else "s"), True):
            roots.update((kind + "/" + name, rel) for name, rel in conventional.items())
        tables = doc.get(kind, [])
        if not isinstance(tables, list):
            raise _MetadataError("cargo-target")
        for table in tables:
            if not isinstance(table, dict):
                raise _MetadataError("cargo-target")
            name, explicit = table.get("name"), table.get("path")
            if not isinstance(name, str) or explicit is not None and not isinstance(explicit, str):
                raise _MetadataError("cargo-target")
            key = kind + "/" + name
            roots[key] = local_path(directory, explicit) if explicit else conventional.get(name, roots.get(key))
    return tuple(sorted((kind, rel) for kind, rel in roots.items() if rel in paths))


@dataclass(frozen=True, slots=True)
class CargoDependency:
    alias: str
    table: tuple[str, ...]
    line: int
    offset: int
    endpoints: tuple[tuple[str, str], ...]
    unrenamed_path: str | None = None


def _cargo_overrides(path: str, doc: dict, manifests: Mapping[str, dict]) -> dict[tuple[str, str], set[tuple[str, str]]]:
    overrides = defaultdict(set)
    patch, replace = doc.get("patch", {}), doc.get("replace", {})
    if not isinstance(patch, dict) or not isinstance(replace, dict):
        raise _MetadataError("cargo-override")
    for source, table in patch.items():
        if not isinstance(table, dict):
            raise _MetadataError("cargo-override")
        for binding, entry in table.items():
            name = entry.get("package", binding) if isinstance(entry, dict) else binding
            if not isinstance(name, str):
                raise _MetadataError("cargo-override")
            overrides[source, name].add(_cargo_endpoint(path, binding, entry, manifests))
    for selector, entry in replace.items():
        name = selector.split(":")[0]
        overrides["crates-io", name].add(_cargo_endpoint(path, name, entry, manifests))
    return overrides


def _index_cargo(paths: frozenset[str], reader: _Reader, rules: Sequence[LayerRule]) -> dict:
    manifests = {}
    by_directory = defaultdict(list)
    for path in sorted(paths):
        if path.lower().endswith(".rs"):
            directory, name = posixpath.split(path)
            by_directory[directory].append(path)
            if name == "main.rs":
                by_directory[posixpath.dirname(directory) + "/*"].append(path)
        elif posixpath.basename(path) == "Cargo.toml":
            if (parsed := reader.parse("rust", path, _parse_cargo)) is not None:
                manifests[path] = parsed
    overrides = {}
    for path, metadata in manifests.items():
        doc = metadata["document"]
        implicit_members = metadata["implicit_members"] = set()
        if "workspace" in doc:
            definitions = doc["workspace"].get("dependencies", {})
            if not isinstance(definitions, dict):
                reader.error("rust", path, "cargo-dependency-table")
                continue
            directory = posixpath.dirname(path)
            patterns = doc["workspace"].get("members", [])
            exclusions = doc["workspace"].get("exclude", [])
            if not all(isinstance(seq, list) and all(isinstance(p, str) for p in seq) for seq in (patterns, exclusions)):
                reader.error("rust", path, "cargo-workspace")
                continue
            pending = [path, *(member for member in manifests if member != path and _match_directory(
                posixpath.relpath(posixpath.dirname(member) or ".", directory or "."), patterns))]
            while pending:
                member = pending.pop()
                entries = [dep for _, dep, _, _ in manifests[member]["rows"]]
                for dep in entries:
                    if isinstance(dep, dict) and isinstance(dep.get("path"), str):
                        base = local_path(posixpath.dirname(member), dep["path"])
                        if base is not None:
                            target = posixpath.normpath(posixpath.join(base, "Cargo.toml"))
                            prefix = posixpath.dirname(path)
                            if (target in manifests and target not in implicit_members
                                    and (not prefix or target.startswith(prefix + "/"))
                                    and not _match_directory(posixpath.relpath(base, prefix or "."), exclusions)):
                                implicit_members.add(target)
                                pending.append(target)
        try:
            overrides[path] = _cargo_overrides(path, doc, manifests)
        except _MetadataError as exc:
            reader.error("rust", path, exc.cause)
    packages = {}
    for path, metadata in manifests.items():
        doc = metadata["document"]
        if "package" not in doc:
            continue
        try:
            workspace = _cargo_workspace(path, manifests)
            roots = _cargo_roots_strict(path, doc, by_directory, paths)
        except (_MetadataError, TypeError) as exc:
            reader.error("rust", path, getattr(exc, "cause", "cargo-target"))
            continue
        dependencies = []
        for context, dep, line, offset in metadata["rows"]:
            alias = context[-1]
            declaring = path
            try:
                if isinstance(dep, dict) and "workspace" in dep:
                    definitions = (manifests[workspace]["document"]["workspace"].get("dependencies", {})
                                   if workspace is not None else {})
                    if (dep["workspace"] is not True or not isinstance(definitions, dict)
                            or alias not in definitions or {"path", "package", "version", "git", "registry"} & dep.keys()):
                        raise _MetadataError("cargo-workspace-dependency")
                    declaring, dep = workspace, definitions[alias]
                endpoint = _cargo_endpoint(declaring, alias, dep, manifests)
                endpoints = {endpoint}
                if endpoint[0] == "external":
                    catalog = overrides.get(workspace or path, {})
                    source = (dep.get("git") or dep.get("registry")) if isinstance(dep, dict) else None
                    if source is None or source == "crates-io" or isinstance(dep, dict) and "git" in dep:
                        endpoints.update(catalog.get((source or "crates-io", endpoint[1]), ()))
                    else:  # Named registries can refer to URLs not present in snapshot metadata.
                        for (origin, name), replacements in catalog.items():
                            if name == endpoint[1] and origin != "crates-io":
                                endpoints.update(replacements)
                endpoints.discard(("path", path))
                unrenamed_path = endpoint[1] if endpoint[0] == "path" and "package" not in dep else None
                dependencies.append(CargoDependency(alias, context[:-1], line, offset, tuple(sorted(endpoints)),
                                                    unrenamed_path))
            except _MetadataError as exc:
                reader.error("rust", path, exc.cause, line, alias)
        packages[path] = {
            "name": doc["package"]["name"], "lib_name": doc.get("lib", {}).get("name", doc["package"]["name"]),
            "workspace": workspace, "roots": roots, "dependencies": tuple(dependencies),
        }
    _cargo_granularity(packages, paths, rules, reader)
    return packages


def _cargo_granularity(packages: Mapping[str, dict], paths: frozenset[str],
                       rules: Sequence[LayerRule], reader: _Reader) -> None:
    explicit = defaultdict(set)
    for package, metadata in packages.items():
        for _, path in metadata["roots"]:
            explicit[path].add(package)
    sources = defaultdict(list)
    for path in sorted(paths):
        if path.lower().endswith(".rs"):
            owners = explicit.get(path) or (cargo_owner(packages, path),)
            for owner in sorted(p for p in owners if p):
                sources[owner].append(path)
    for rule in rules:
        from_packages = {pkg for pkg in packages if selected(pkg, rule)}
        source_files = {pkg for pkg, files in sources.items() if any(selected(p, rule) for p in files)}
        from_packages.update(source_files)
        targets = set()
        for selector in rule.to_globs:
            for pkg, files in sources.items():
                if matches_any_glob(pkg, (selector,)):
                    targets.add(pkg)
                elif from_packages - {pkg} and any(matches_any_glob(p, (selector,)) for p in files):
                    reader.errors.append(LayerInputError(
                        rule.id, "rust", pkg, "cargo-selector-granularity", detail=
                        f"to selector {selector!r} selects source in foreign package {packages[pkg]['name']} "
                        f"but misses {pkg}. Use {pkg!r} or its package subtree.",
                    ))
            targets.update(pkg for pkg in packages if matches_any_glob(pkg, (selector,)))
        for pkg in sorted(source_files):
            if (rule.to_external or targets - {pkg}) and not selected(pkg, rule):
                selector = next(g for g in rule.from_globs
                                if any(selected(p, rule) and matches_any_glob(p, (g,)) for p in sources[pkg]))
                correction = (f"Remove the matching except_from selector for {pkg!r}."
                              if matches_any_glob(pkg, rule.from_globs) else f"Include {pkg!r} in from.")
                reader.errors.append(LayerInputError(
                    rule.id, "rust", pkg, "cargo-selector-granularity", detail=
                    f"from selector {selector!r} selects package {packages[pkg]['name']} "
                    f"without selecting {pkg}. {correction}",
                ))


def cargo_owner(packages: Mapping[str, Mapping[str, object]], path: str) -> str | None:
    for parent in ancestors(posixpath.dirname(path)):
        candidate = posixpath.join(parent, "Cargo.toml")
        if candidate in packages:
            return candidate
    return None


_JSON_STRING = r'"(?:\\[\s\S]|[^"\\])*"'
_JSONC_COMMENTS = re.compile(_JSON_STRING + r"|//[^\n]*|/\*[\s\S]*?\*/")
_JSONC_TRAILING = re.compile(_JSON_STRING + r"|,(?=\s*[}\]])")


def _json_object(src: str, *, jsonc: bool = False) -> dict:
    def blank_trailing_comma(match: re.Match[str]) -> str:
        raw = match[0]
        if raw.startswith('"'):
            return raw
        if raw == ",":
            previous = match.start() - 1
            while previous >= 0 and match.string[previous].isspace():
                previous -= 1
            if previous < 0 or match.string[previous] in "{[,:":
                return raw
        return " "

    def object_pairs(pairs: list[tuple[str, object]]) -> dict:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise _MetadataError("manifest-duplicate-key")
        return result

    def reject_constant(constant: str) -> None:
        raise _MetadataError("manifest-syntax")

    if jsonc:
        # First remove comments, then recognize trailing commas (also before
        # comments). Strings are consumed whole in both passes.
        src = _JSONC_COMMENTS.sub(
            lambda match: match[0] if match[0].startswith('"') else re.sub(r"[^\n]", " ", match[0]), src,
        )
        src = _JSONC_TRAILING.sub(blank_trailing_comma, src)
    doc = json.loads(src, object_pairs_hook=object_pairs, parse_constant=reject_constant)
    if not isinstance(doc, dict):
        raise _MetadataError("manifest-object")
    _check_depth(doc)
    return doc


def _string_list(value: object, cause: str) -> list[str]:
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return value
    raise _MetadataError(cause)


def _workspace_dirs(directories: Sequence[str], patterns: Sequence[str]) -> tuple[set[str], bool]:
    positive, negative = [], []
    uncertain = False
    for pattern in patterns:
        group = negative if pattern.startswith("!") else positive
        operand = pattern.removeprefix("!").removeprefix("./").rstrip("/")
        if any(char in operand for char in "\\[]") or re.search(r"[@?!*+]\(", pattern):
            uncertain = True
            continue
        if not operand or local_path("", operand) is None or ".." in operand.split("/"):
            raise _MetadataError("workspace-pattern")
        expanded = [""]
        for index, part in enumerate(re.split(r"(\{[^{}]*\})", operand)):
            choices = part[1:-1].split(",") if index % 2 else [part]
            if (index % 2 and (len(choices) < 2 or not all(choices))
                    or not index % 2 and ("{" in part or "}" in part)
                    or len(expanded) * len(choices) > _MAX_CANDIDATES):
                uncertain = True
                break
            expanded = [prefix + choice for prefix in expanded for choice in choices]
        else:
            if any(local_path("", item) is None or ".." in item.split("/") for item in expanded):
                raise _MetadataError("workspace-pattern")
            group.extend(expanded)
    members = {directory for directory in directories if _match_directory(directory, positive)
               and not _match_directory(directory, negative)}
    return members, uncertain


_YAML_SCALAR = re.compile(r'''(?:"(?:\\.|[^"\\])*"|'(?:''|[^'])*'|[^,'"#\s][^,'"#]*)(?=\s*(?:,|$))''')


def _yaml_patterns(text: str) -> list[str] | None:
    """Read pnpm's string-list subset. Other YAML features leave membership open."""
    def remove_comment(line: str) -> str:
        quote = ""
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == quote:
                if quote == "'" and line[i:i + 2] == "''":
                    i += 2
                    continue
                quote = ""
            elif quote == '"' and ch == "\\":
                i += 2
                continue
            elif not quote and ch in "\"'":
                quote = ch
            elif not quote and ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
            i += 1
        return line.rstrip()

    lines = [line for raw in text.split("\n") if (line := remove_comment(raw))]
    declarations = [i for i, line in enumerate(lines) if re.match(r"^packages\s*:", line)]
    if not declarations:
        return [] if not lines else None
    if len(declarations) != 1:
        raise _MetadataError("manifest-duplicate-key")
    i = declarations[0]
    first = lines[i].split(":", 1)[1].strip()
    continuation = []
    for line in lines[i + 1:]:
        if not line[0].isspace() and not line.startswith(("-", "]")):
            break
        continuation.append(line.strip())
    if first.startswith("["):
        flow = " ".join([first, *continuation])
        if not flow.endswith("]"):
            raise _MetadataError("pnpm-workspace-syntax")
        remaining = flow[1:-1].strip()
        items = []
        while remaining:
            match = _YAML_SCALAR.match(remaining)
            if match is None:
                return None
            items.append(match[0].strip())
            remaining = remaining[match.end():].strip().removeprefix(",").strip()
    elif not first and all(line.startswith("- ") for line in continuation):
        items = [line[2:].strip() for line in continuation]
    else:
        return None
    patterns = []
    for item in items:
        if item.startswith("'") and item.endswith("'"):
            patterns.append(item[1:-1].replace("''", "'"))
        elif item.startswith('"') and item.endswith('"'):
            try:
                patterns.append(json.loads(item))
            except ValueError:
                return None
        elif item and item[0] not in "&*!>|[{:?\"'" and ": " not in item:
            patterns.append(item)
        else:
            return None
    return patterns


def _index_js(
    paths: frozenset[str], reader: _Reader, rules: Sequence[LayerRule],
) -> tuple[dict, dict, dict, bool]:
    package_paths = {posixpath.dirname(path): path for path in paths if posixpath.basename(path) == "package.json"}
    configs = {path for path in paths if posixpath.basename(path) in ("tsconfig.json", "jsconfig.json")}
    sources = {path for path in paths if posixpath.splitext(path)[1].lower() in
               {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"} and guarded(path, rules)}
    packages, needed_packages, needed_configs = {}, set(), set()
    for directory in {posixpath.dirname(path) for path in sources}:
        if (pkg := nearest_package(directory, package_paths)) is not None:
            needed_packages.add(pkg)
        if (cfg := nearest_config(directory, configs)) is not None:
            needed_configs.add(cfg)
    if "" in package_paths:
        root = reader.parse("jsts", "package.json", _json_object)
        if root is not None:
            packages[""] = root
    workspace_dirs = set()
    workspace_unknown = False
    root = packages.get("", {})
    try:
        if "workspaces" in root:
            works = root["workspaces"]
            patterns = _string_list(works.get("packages") if isinstance(works, dict) else works, "npm-workspaces")
            workspace_dirs, workspace_unknown = _workspace_dirs(package_paths, patterns)
    except _MetadataError as exc:
        reader.error("jsts", "package.json", exc.cause)
    if "pnpm-workspace.yaml" in paths:
        patterns = reader.parse("jsts", "pnpm-workspace.yaml", _yaml_patterns)
        if patterns is None:
            workspace_unknown = True
        else:
            try:
                members, uncertain = _workspace_dirs(package_paths, patterns)
                workspace_dirs.update(members)
                workspace_unknown |= uncertain
            except _MetadataError as exc:
                reader.error("jsts", "pnpm-workspace.yaml", exc.cause)
    for directory in sorted((needed_packages | workspace_dirs) - {""}):
        if (package := reader.parse("jsts", package_paths[directory], _json_object)) is not None:
            packages[directory] = package
    workspaces = defaultdict(list)
    for directory in sorted(workspace_dirs | ({""} if root.get("name") else set())):
        if not isinstance(name := packages.get(directory, {}).get("name"), str) or not name:
            if directory in packages:
                reader.error("jsts", package_paths[directory], "workspace-package-name")
        else:
            workspaces[name].append(directory)

    effective = {}
    documents = {}

    def resolve(path: str, chain: tuple[str, ...] = ()) -> dict:
        if path in chain:
            raise _MetadataError("tsconfig-extends-cycle")
        if len(chain) > _MAX_EXTENDS:
            raise _MetadataError("tsconfig-extends-cap")
        if path in effective:
            settings = effective[path]
            if len(chain) + settings["hops"] > _MAX_EXTENDS:
                raise _MetadataError("tsconfig-extends-cap")
            return settings
        if path not in documents:
            documents[path] = reader.parse("jsts", path, lambda src: _json_object(src, jsonc=True))
        doc = documents[path]
        if doc is None:
            return {"unknown": True, "hops": 0}
        directory = posixpath.dirname(path)
        settings = {"unknown": bool(doc.get("references")), "hops": 0}
        extends = doc.get("extends", [])
        if isinstance(extends, str):
            extends = [extends]
        for operand in _string_list(extends, "tsconfig-extends"):
            if not operand.startswith(("./", "../")):
                settings["unknown"] = True
                continue
            parent = local_path(directory, operand)
            if parent is None:
                raise _MetadataError("tsconfig-extends-outside")
            if parent not in paths and not parent.endswith(".json"):
                parent += ".json"
            if parent not in paths:
                raise _MetadataError("tsconfig-extends-missing")
            inherited = resolve(parent, (*chain, path))
            settings.update({key: value for key, value in inherited.items() if key not in ("unknown", "hops")})
            settings["unknown"] |= inherited["unknown"]
            settings["hops"] = max(settings["hops"], inherited["hops"] + 1)
        compiler = doc.get("compilerOptions", {})
        if not isinstance(compiler, dict):
            raise _MetadataError("tsconfig-options")
        if "baseUrl" in compiler:
            operand = compiler["baseUrl"]
            if not isinstance(operand, str) or (base := local_path(directory, operand)) is None:
                raise _MetadataError("tsconfig-base-url")
            settings["base_url"] = base
        if "paths" in compiler:
            if not isinstance(mappings := compiler["paths"], dict):
                raise _MetadataError("tsconfig-paths")
            settings["paths_base"] = settings.get("base_url", directory)
            settings["paths"] = {key: tuple(_string_list(value, "tsconfig-paths")) for key, value in mappings.items()}
        effective[path] = settings
        return settings

    for path in sorted(needed_configs or (configs if not sources else ())):
        try:
            resolve(path)
        except _MetadataError as exc:
            reader.error("jsts", path, exc.cause)
            effective[path] = {"unknown": True, "hops": 0}
    return dict((name, tuple(dirs)) for name, dirs in workspaces.items()), effective, packages, workspace_unknown


def nearest_config(directory: str, configs: object) -> str | None:
    for parent in ancestors(directory):
        for name in ("tsconfig.json", "jsconfig.json"):
            path = posixpath.join(parent, name)
            if path in configs:
                return path
    return None


def nearest_package(directory: str, packages: object) -> str | None:
    return next((parent for parent in ancestors(directory) if parent in packages), None)


def build_manifest_index(
    listing: frozenset[str] | Sequence[str],
    read_bytes: Callable[[str], bytes],
    scoped_rules: Sequence[LayerRule],
) -> ManifestIndex:
    """Read resolution metadata from the caller's strictly bounded snapshot."""
    reader = _Reader(read_bytes)
    rules = tuple(scoped_rules)
    lang_rules = {lang: tuple(rule for rule in rules if lang in rule.langs) for lang in ("rust", "jsts", "python")}
    if len(listing) > _MAX_ENTRIES:
        return ManifestIndex({}, (), {}, {}, (LayerInputError("", "", ".", "layer-input-entry-cap"),), {})
    paths = frozenset(listing)
    rust = _index_cargo(paths, reader, lang_rules["rust"]) if lang_rules["rust"] else {}
    workspaces, configs, packages, uncertain = _index_js(paths, reader, lang_rules["jsts"]) if lang_rules["jsts"] else ({}, {}, {}, False)
    configs[""] = {"paths": paths, "rules": rules, "packages": packages, "workspace_unknown": uncertain}
    python_roots = ("", "src") if any(path.startswith("src/") and path.endswith(".py") for path in paths) else ("",)
    return ManifestIndex(rust, python_roots if lang_rules["python"] else (), workspaces, configs,
                         tuple(reader.errors), reader.reads)
