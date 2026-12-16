"""Resolve JavaScript and TypeScript layer sites against the current snapshot."""

from __future__ import annotations

import posixpath
import re

from goodfence.langs._manifests import (
    LOCAL_UNKNOWN_PATH, UNKNOWN, emit, external_candidate, frontend_index, guarded, local_path,
    nearest_config, nearest_package, path_candidate, snapshot_context, snapshot_paths, source_rules,
)
from goodfence.model import BlobFacts, JsSiteFact, LayerInputError

JSTS_EXTS: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})
_NODE_NEXT_EXTS = {".js": (".ts", ".tsx"), ".mjs": (".mts",), ".cjs": (".cts",)}
_DECL_EXTS = {".js": ".d.ts", ".mjs": ".d.mts", ".cjs": ".d.cts"}
_JS_PACKAGE = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*")


def _js_candidates(base, paths, files, type_only=False):
    stem, suffix = posixpath.splitext(base)
    if suffix and base in paths and suffix not in _NODE_NEXT_EXTS:
        return [path_candidate(base, files)]
    owners = [base]
    owners.extend(stem + ext for ext in _NODE_NEXT_EXTS.get(suffix, ()))
    if type_only and suffix in _DECL_EXTS:
        owners.append(stem + _DECL_EXTS[suffix])
    if suffix not in JSTS_EXTS:
        extensions = sorted(JSTS_EXTS | set(_DECL_EXTS.values()) if type_only else JSTS_EXTS)
        owners.extend(base + ext for ext in extensions)
        owners.extend(posixpath.join(base, "index" + ext) for ext in extensions)
    return [path_candidate(path, files) for path in owners if path in paths]


def _js_mapping(mappings, operand):
    if operand in mappings:
        return [(mappings[operand], "")]
    results, best, unsupported = [], (-1, -1), False
    for pattern, value in mappings.items():
        if "*" not in pattern:
            continue
        prefix, _, end = pattern.partition("*")
        suffix = end.rsplit("*", 1)[-1]
        if not operand.startswith(prefix) or not operand.endswith(suffix) or len(operand) < len(prefix) + len(suffix):
            continue
        if "*" in end:
            unsupported = True
            continue
        rank = len(prefix), len(suffix)
        if rank > best:
            results, best = [], rank
        if rank == best:
            results.append((value, operand[len(prefix):len(operand) - len(suffix)]))
    if unsupported:
        results.append((None, ""))
    return results


class _JSResolutionCap(ValueError):
    pass


class _JSResolver:
    def __init__(self, files, sink, index):
        index = frontend_index(files, sink, "jsts", index)
        self.files, self.sink, self.index = files, sink, index
        self.paths, self.rules = snapshot_paths(index, files), source_rules(index, "jsts")
        context = snapshot_context(index)
        self.packages = context.get("packages", {})
        self.workspace_unknown = context.get("workspace_unknown", False)
        self.settings = {}

    def guarded(self, path):
        return guarded(path, self.rules)

    def replay(self, path: str, facts: BlobFacts) -> None:
        self.sink.note_source("jsts", path)
        directory = posixpath.dirname(path)
        for error in facts.errors:
            self.sink.record_error(LayerInputError("", "jsts", path, error.cause, error.line_or_none))
        for site in facts.layer_ops:
            assert isinstance(site, JsSiteFact)
            literal, provenance = site.literal_or_none, site.provenance
            candidates = [UNKNOWN]
            if literal is not None and not site.uncertain:
                try:
                    candidates = self.resolve(directory, literal, type_only=provenance == "type-only")
                except _JSResolutionCap as exc:
                    self.sink.record_error(LayerInputError("", "jsts", path, str(exc), site.line))
                    continue
                if literal.startswith("node:"):
                    provenance = "node-builtin"
            emit(self.sink, "jsts", path, site.line, site.offset, site.form, site.operand, candidates, provenance)

    def _bounded_extend(self, candidates, more):
        if len(candidates) + len(more) > 256:
            raise _JSResolutionCap("layer-candidate-cap")
        candidates.extend(more)

    def _local(self, directory, operand, type_only):
        path = local_path(directory, operand)
        return _js_candidates(path, self.paths, self.files, type_only) if path is not None else []

    def _package_targets(self, directory, value, wildcard, depth, *, imports, type_only):
        if depth > 16:
            raise _JSResolutionCap("layer-redirect-cap")
        if isinstance(value, str):
            operand = value.replace("*", wildcard)
            if operand.startswith("./"):
                target = local_path(directory, operand)
                prefix = directory + "/" if directory else ""
                if target is None or not target.startswith(prefix) or "/node_modules/" in "/" + target:
                    return [UNKNOWN]
                return _js_candidates(target, self.paths, self.files, type_only) or [LOCAL_UNKNOWN_PATH]
            if imports and not operand.startswith((".", "/")):
                return self._bare(directory, operand, depth + 1, type_only)
            return [UNKNOWN]
        if isinstance(value, (list, dict)):
            result = []
            for item in value if isinstance(value, list) else value.values():
                self._bounded_extend(result, self._package_targets(directory, item, wildcard, depth,
                                                                   imports=imports, type_only=type_only))
            return result or [UNKNOWN]
        return [UNKNOWN]

    def _package_entry(self, directory, leaf, depth, type_only):
        document = self.packages.get(directory, {})
        if "exports" in document:
            exports = document["exports"]
            subpath = "./" + leaf if leaf else "."
            if isinstance(exports, dict) and any(key.startswith(".") for key in exports):
                entries = _js_mapping(exports, subpath)
            else:
                entries = [(exports, "")] if not leaf else []
            result = []
            for value, wildcard in entries:
                self._bounded_extend(result, self._package_targets(directory, value, wildcard, depth,
                                                                   imports=False, type_only=type_only))
            return result or [UNKNOWN]
        if leaf:
            return self._package_targets(directory, "./" + leaf, "", depth, imports=False, type_only=type_only)
        result = _js_candidates(directory or ".", self.paths, self.files, type_only)
        if not directory:
            result = [path_candidate("index" + ext, self.files) for ext in sorted(JSTS_EXTS) if "index" + ext in self.paths]
        for key in ("types", "module", "main"):
            if key in document:
                value = document[key]
                endpoint = "./" + value.removeprefix("./") if isinstance(value, str) and not value.startswith("/") else None
                self._bounded_extend(result, self._package_targets(directory, endpoint, "", depth,
                                                                   imports=False, type_only=type_only))
        return result or [LOCAL_UNKNOWN_PATH]

    def _bare(self, directory, operand, depth=0, type_only=False):
        if depth > 16:
            raise _JSResolutionCap("layer-redirect-cap")
        if operand.startswith("#"):
            package = nearest_package(directory, self.packages)
            mappings = self.packages.get(package, {}).get("imports", {})
            if not isinstance(mappings, dict):
                return [UNKNOWN]
            result = []
            for value, wildcard in _js_mapping(mappings, operand):
                self._bounded_extend(result, self._package_targets(package, value, wildcard, depth,
                                                                   imports=True, type_only=type_only))
            return result or [UNKNOWN]
        if operand.startswith("node:"):
            name = operand[5:].split("/", 1)[0]
            return [external_candidate(name)] if _JS_PACKAGE.fullmatch(name) else [UNKNOWN]
        parts = operand.split("/")
        count = 2 if operand.startswith("@") else 1
        name = "/".join(parts[:count])
        if "!" in operand or not _JS_PACKAGE.fullmatch(name) or any(not part or part in (".", "..") for part in parts[count:]):
            return [UNKNOWN]
        leaf = "/".join(parts[count:])
        package = nearest_package(directory, self.packages)
        own = self.packages.get(package, {})
        if own.get("name") == name and "exports" in own:
            return self._package_entry(package, leaf, depth, type_only)
        workspaces = self.index.jsts_workspaces.get(name)
        if not workspaces:
            return [UNKNOWN] if self.workspace_unknown else [external_candidate(name)]
        candidates = [UNKNOWN] if self.workspace_unknown else []
        for workspace in workspaces:
            self._bounded_extend(candidates, self._package_entry(workspace, leaf, depth, type_only))
        return candidates

    def resolve(self, directory, operand, type_only=False):
        if operand.startswith(("./", "../")) or operand in (".", ".."):
            target = local_path(directory, operand)
            if target is None:
                return [UNKNOWN]
            missing = UNKNOWN if "node_modules" in target.split("/") else LOCAL_UNKNOWN_PATH
            return _js_candidates(target, self.paths, self.files, type_only) or [missing]
        if operand.startswith(("node:", "#", "/")):
            return self._bare(directory, operand, type_only=type_only)
        if directory not in self.settings:
            config = nearest_config(directory, self.index.jsts_tsconfigs)
            self.settings[directory] = self.index.jsts_tsconfigs.get(config, {})
        settings = self.settings[directory]
        mappings = _js_mapping(settings.get("paths", {}), operand)
        candidates = []
        uncertain = settings.get("unknown", False)
        for replacements, wildcard in mappings:
            if replacements is None:
                uncertain = True
                continue
            for replacement in replacements:
                if replacement.count("*") > 1:
                    uncertain = True
                    continue
                target = replacement.replace("*", wildcard)
                self._bounded_extend(candidates, self._local(settings["paths_base"], target, type_only))
        if not candidates and "base_url" in settings:
            candidates = self._local(settings["base_url"], operand, type_only)
        if uncertain:
            self._bounded_extend(candidates, [UNKNOWN])
        if candidates or mappings:
            return candidates or [UNKNOWN]
        return self._bare(directory, operand, type_only=type_only)
