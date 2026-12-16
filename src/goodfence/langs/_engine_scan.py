"""Coordinate portable engine facts, physical shader graphs and snapshot-local ownership."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import replace
from functools import partial
from posixpath import splitext

from goodfence import git_io
from goodfence.blob_facts import RawBlobs, classify_decode_profile
from goodfence.config import GoodfenceConfig
from goodfence.config_values import SHADER_LANGS, is_layer_path
from goodfence.langs._cfamily import BraceReplay, get_brace_blob, is_test_path
from goodfence.langs._csharp_layers import resolve_csharp
from goodfence.langs._csharp_ops import csharp_facts
from goodfence.langs._include_layers import resolve_includes
from goodfence.langs._unity_index import _ignored, unity_index
from goodfence.langs._wgsl_layers import resolve_wgsl
from goodfence.langs.csharp import scan_csharp
from goodfence.langs.shaders import shader_facts
from goodfence.layer_match import EngineContext
from goodfence.model import BlobFacts, GraphBuilder, LayerInputError, LayerRef, LayerSink, ScannerResult
from goodfence.source_io import LayerInputReadError, snapshot_dirs

SHADER_EXTS = {
    "wgsl": frozenset({".wgsl", ".wesl"}),
    "hlsl": frozenset({".hlsl", ".hlsli", ".ush", ".usf", ".fxh", ".cginc", ".compute"}),
    "gdshader": frozenset({".gdshader", ".gdshaderinc"}),
}


def unity_ignored(path: str) -> bool:
    return path.startswith(("Assets/", "Packages/")) and _ignored(path)


class MemoryInputs:
    """Bounded source and metadata reads for callers supplying an in-memory repository."""

    tree_oid = None

    def __init__(self, files: dict[str, str], cfg: GoodfenceConfig, paths: frozenset[str] | None = None,
                 raw_blobs: RawBlobs | None = None):
        self.files = files
        self.raw_blobs = raw_blobs or {}
        listing = files if paths is None else paths
        if len(listing) > git_io._MAX_ENTRIES:
            raise LayerInputReadError(".", "layer-input-entry-cap", fatal=True)
        paths = {p for p in listing if ".git" not in p.split("/") and p.partition("/")[0] != ".goodfence"}
        self.blocked = {p: "path-spelling" for p in paths if not is_layer_path(p)}
        self.all_repo_paths = frozenset(paths - self.blocked.keys())
        self.dirs = snapshot_dirs(self.all_repo_paths)
        self.excluded_dirs = frozenset(cfg.exclude_dirs)
        self.globs = cfg.generated_globs + cfg.vendor_globs
        self.eligible_paths = frozenset(
            p for p in self.all_repo_paths if not self.excluded(p)
        )
        self._manifest_bytes: dict[str, bytes] = {}
        self.fatal_error = None
        self._consumed = set()
        self._remaining = git_io._MAX_SOURCE

    def excluded(self, path):
        return git_io._path_is_excluded(path, self.excluded_dirs, self.globs)

    def record_listing_errors(self, sink, rules, path_language):
        for path, cause in sorted(self.blocked.items()):
            for rule in rules:
                for lang in rule.langs:
                    sink.record_error(LayerInputError(rule.id, lang, path, cause))

    def _read(self, path):
        if path not in self.all_repo_paths or path not in self.files:
            raise LayerInputReadError(path, "missing-input")
        if path in self.raw_blobs:
            raw = self.raw_blobs[path][0]
        else:
            raw = self.files[path].encode("utf-8", "surrogatepass")
        if path not in self._consumed:
            self._remaining -= len(raw)
            self._consumed.add(path)
            if self._remaining < 0:
                self.fatal_error = LayerInputReadError(path, "source-byte-limit", fatal=True)
                raise self.fatal_error
        return raw

    def read_bytes(self, path):
        raw = self._read(path)
        if len(raw) > 1024**2:
            self.fatal_error = LayerInputReadError(path, "manifest-byte-limit", fatal=True)
            raise self.fatal_error
        if b"\0" in raw:
            raise LayerInputReadError(path, "nul-byte")
        self._manifest_bytes[path] = raw
        return raw

    def source_bytes(self, paths: Iterable[str]) -> Iterator[tuple[str, bytes]]:
        for path in sorted(set(paths)):
            yield path, self._manifest_bytes[path] if path in self._manifest_bytes else self._read(path)

    def verify(self):
        if self.fatal_error:
            raise self.fatal_error


def _decode(path, raw):
    if b"\0" in raw:
        raise LayerInputReadError(path, "nul-byte")
    try:
        text = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeError as exc:
        raise LayerInputReadError(path, "invalid-utf8") from exc
    profile = classify_decode_profile(raw, text, mode="layer-strict", codec="utf-8-sig")
    return text, (raw, profile)


class _Scan:
    def __init__(self, lang, files, ctx, sink, raw_blobs):
        self.lang = lang
        self.files = files
        self.ctx = ctx
        self.sink = sink
        self.raw_blobs = raw_blobs
        self.facts: dict[str, BlobFacts] = {}
        self.graph = GraphBuilder(lang)
        self.package = lang + ":workspace"
        self.replay = BraceReplay()
        self.uncertain = set()
        self.registered = set()

    def error(self, exc: LayerInputReadError, line=None):
        if exc.fatal or self.sink is None:
            raise exc
        self.sink.record_error(LayerInputError("", self.lang, exc.path, exc.cause, line, exc.detail))

    def note(self, path):
        if path in self.registered:
            return
        self.registered.add(path)
        if self.sink is not None:
            self.sink.note_source(self.lang, path)
        if self.lang != "csharp":
            self.graph.add_node(self.package, path)

    def extract(self, path, text, raw_blobs):
        structural = path in self.files
        if self.lang == "csharp":
            extractor = partial(csharp_facts, text)
            profile = "csharp-layer-v1"
        else:
            extractor = partial(shader_facts, self.lang, text, dependencies_only=not structural)
            profile = "shader-v1" if structural else "shader-layer-v1"
        try:
            facts = get_brace_blob(path, text, raw_blobs, self.lang, splitext(path)[1].lower(),
                                   extractor, profile=profile)
        except ValueError as exc:
            raise LayerInputReadError(path, "engine-syntax", str(exc), fatal="depth exceeded" in str(exc)) from exc
        for err in facts.errors:
            self.error(LayerInputReadError(path, err.cause, fatal=err.cause.endswith("-cap")), err.line_or_none)
        if facts.errors:
            # The sink already has each physical diagnostic. Keep resolving the intact operations.
            facts = replace(facts, errors=())
        self.facts[path] = facts
        return facts

    def load(self, path):
        """Include closure can reach excluded, extensionless or foreign-language headers."""
        if path not in self.facts:
            self.note(path)
            raw = dict(self.ctx.read_sources((path,))).get(path)
            if raw is None:
                raise LayerInputReadError(path, "missing-input")
            text, blob = _decode(path, raw)
            self.extract(path, text, {path: blob})
        return self.facts[path]

    def index(self, paths):
        """Batch index-wide reads before visiting consumers. Retain no resolved data in the cache."""
        missing = paths - self.facts.keys()
        for path, raw in self.ctx.read_sources(sorted(missing)):
            try:
                text, blob = _decode(path, raw)
                self.extract(path, text, {path: blob})
            except LayerInputReadError as exc:
                self.error(exc)
            missing.remove(path)
        if missing:
            raise LayerInputReadError(min(missing), "missing-input")

    def csharp(self):
        ctx = self.ctx
        index = unity_index(ctx) if ctx.options.csharp.unity else None
        scripts = {path for path in ctx.paths if path.lower().endswith(".cs")}
        seeds = set(self.files)
        if index is not None:
            scripts = {p for p in scripts if not unity_ignored(p)}
            seeds.intersection_update(scripts)
            seeds.update(scripts.intersection(index.owners))
            if self.sink is not None:
                self.sink.bind_roles(index.roles)
                for notice in index.notices:
                    self.sink.note_notice(notice)
                for path in sorted(index.owners):
                    self.note(path)
                for ref in index.refs:
                    self.sink.record(ref)
        for path in sorted(seeds):
            self.note(path)
        for path in sorted(scripts.intersection(self.files)):
            self.extract(path, self.files[path], self.raw_blobs)
        self.index(scripts)
        if self.sink is not None:
            for ref in resolve_csharp(ctx, self.facts, frozenset(seeds), index):
                self.sink.record(ref)

    def edge(self, ref: LayerRef):
        if self.sink is not None:
            self.sink.record(ref)
        unknown = not ref.candidates
        for candidate in ref.candidates:
            if candidate.kind == "path":
                self.note(candidate.target)
                self.graph.add_edge(self.package, ref.source, candidate.target, at=(ref.source, ref.site.line))
            elif candidate.kind == "unresolved":
                unknown = True
        if unknown:
            self.uncertain.add((ref.source, ref.site.offset, ref.site.form, ref.raw_operand))

    def shaders(self):
        self.graph.nodes_of(self.package)  # Even an empty selection has a workspace.
        seeds = frozenset(self.files)
        for path, text in sorted(self.files.items()):
            self.note(path)
            try:
                facts = self.extract(path, text, self.raw_blobs)
            except LayerInputReadError as exc:
                self.error(exc)
                continue
            if is_test_path(path):
                self.replay.tokens[path] = facts.token_count
                self.replay.macros[path] = facts.macro_count
            else:
                self.replay.add(path, self.lang, self.package, facts)
        if self.lang == "wgsl":
            self.ctx.validate_roots(("wgsl",))
            self.index({p for p in self.ctx.paths - seeds if p.lower().endswith((".wgsl", ".wesl"))})
            refs = resolve_wgsl(self.ctx, self.facts, seeds)
        else:
            refs = resolve_includes(self.lang, self.ctx, seeds, self.load)
        for ref in refs:
            self.edge(ref)


def scan_engine(
    lang: str, files: dict[str, str], *, ctx: EngineContext | None = None,
    layer_sink: LayerSink | None = None, raw_blobs: RawBlobs | None = None,
) -> ScannerResult:
    if lang != "csharp" and lang not in SHADER_LANGS:
        raise ValueError(f"unsupported engine language {lang!r}")
    if ctx is None:
        cfg = GoodfenceConfig()
        source = MemoryInputs(files, cfg, raw_blobs=raw_blobs)
        ctx = EngineContext(source.all_repo_paths, source.eligible_paths, source.dirs, source.blocked,
                            (), cfg.engine, source.read_bytes, source.source_bytes)
        normalized, blobs = {}, {}
        suffixes = SHADER_EXTS.get(lang, {".cs"})
        paths = (p for p in source.eligible_paths if splitext(p)[1].lower() in suffixes)
        for path, raw in source.source_bytes(paths):
            try:
                normalized[path], blobs[path] = _decode(path, raw)
            except LayerInputReadError as exc:
                if layer_sink is None:
                    raise
                layer_sink.record_error(LayerInputError("", lang, path, exc.cause))
        files, raw_blobs = normalized, blobs
    scan = _Scan(lang, files, ctx, layer_sink, raw_blobs)
    try:
        if lang == "csharp":
            scan.csharp()
        else:
            scan.shaders()
    except LayerInputReadError as exc:
        scan.error(exc)
    if lang == "csharp":
        return scan_csharp(files, raw_blobs=raw_blobs)
    scan.graph.add_unresolved(scan.package, len(scan.uncertain))
    return scan.replay.result(scan.graph.build())
