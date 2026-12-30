"""Polyglot language registry and unified repository scanner."""

from __future__ import annotations

import posixpath
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, cast

from goodfence import config as _cfg
from goodfence.source_io import LayerInputReadError
from goodfence.blob_facts import RawBlob, RawBlobs, decode_legacy_source
from goodfence.config import GoodfenceConfig
from goodfence.config_values import AUTO_LANGS, SHADER_LANGS, SCRIPT_LANGS
from goodfence.langs import shell, pwsh
from goodfence.script_ratchet import EXTENSIONS, ScriptSnapshot, scan_scripts
from goodfence.langs._engine_scan import MemoryInputs, SHADER_EXTS, scan_engine, unity_ignored
from goodfence.layer_match import EngineContext
from goodfence.git_io import walk_repo_files, walk_tree_files
from goodfence.langs.cpp import CPP_EXTS, scan_cpp
from goodfence.langs.csharp import CSHARP_EXTS, scan_csharp
from goodfence.langs.jsts import JSTS_EXTS, scan_jsts
from goodfence.langs.mobile import MOBILE_EXTS, scan_mobile
from goodfence.langs.python import PYTHON_EXTS, scan_python
from goodfence.langs.rust import RUST_EXTS, scan_rust
from goodfence.model import (
    BlobFacts, LayerInputError, LayerRule, LayerSink, ManifestIndex, ScanSnapshot, ScannerResult,
)

if TYPE_CHECKING:
    from goodfence.layers import LayerSnapshot


class ScannerFn(Protocol):
    def __call__(self, files: dict[str, str], /, *, raw_blobs: RawBlobs | None = None) -> ScannerResult: ...


class _LayerScannerFn(Protocol):
    def __call__(
        self,
        files: dict[str, str],
        /,
        *,
        layer_sink: LayerSink | None = None,
        manifest_index: ManifestIndex | None = None,
        raw_blobs: RawBlobs | None = None,
    ) -> ScannerResult: ...


SCRIPT_SCANNERS = {"shell": shell, "powershell": pwsh}
LANG_REGISTRY: dict[str, tuple[frozenset[str], ScannerFn]] = {
    "rust": (RUST_EXTS, scan_rust),
    "python": (PYTHON_EXTS, scan_python),
    "cpp": (CPP_EXTS, scan_cpp),
    "csharp": (CSHARP_EXTS, scan_csharp),
    "jsts": (JSTS_EXTS, scan_jsts),
    "mobile": (MOBILE_EXTS, scan_mobile),
    **{lang: (exts, partial(scan_engine, lang)) for lang, exts in SHADER_EXTS.items()},
    "shell": (EXTENSIONS["shell"], partial(scan_scripts, "shell", shell.scan)),
    "powershell": (EXTENSIONS["powershell"] | {".psd1"}, partial(scan_scripts, "powershell", pwsh.scan)),
}

ALL_LANGS: tuple[str, ...] = tuple(LANG_REGISTRY.keys())


def _ext_to_lang(langs: Sequence[str]) -> dict[str, str]:
    return {ext: lang for lang in langs for ext in LANG_REGISTRY[lang][0]}


def _path_language(path: str, exts: Mapping[str, str]) -> str:
    ext = posixpath.splitext(path)[1].lower()
    lang = exts.get(ext, "")
    return "" if lang == "rust" and ext == ".toml" and posixpath.basename(path) != "Cargo.toml" else lang


def _scoped_rules(rules: Sequence[LayerRule], langs: Sequence[str]) -> tuple[LayerRule, ...]:
    return tuple(
        replace(rule, langs=enabled) for rule in rules
        if (enabled := tuple(lang for lang in rule.langs if lang in langs))
    )


def _manifest_index(
    paths: frozenset[str], read_bytes: Callable[[str], bytes], rules: Sequence[LayerRule],
) -> ManifestIndex:
    try:
        from goodfence.langs._manifests import build_manifest_index
    except ModuleNotFoundError as exc:
        if exc.name != "goodfence.langs._manifests":
            raise
        raise ValueError("layer scanning requires the manifest index builder or an injected ManifestIndex") from exc
    return build_manifest_index(paths, read_bytes, rules)


def resolve_langs(langs_spec: str | Sequence[str] | None = None) -> list[str]:
    """Parses `'auto'` or comma-separated language names into validated frontend keys."""
    if langs_spec is None or langs_spec in ("auto", ["auto"], ("auto",)):
        return list(AUTO_LANGS)
    raw = langs_spec.split(",") if isinstance(langs_spec, str) else list(langs_spec)
    selected: list[str] = []
    aliases = _cfg.LANG_ALIASES
    for item in raw:
        key = item.strip().lower()
        if not key:
            continue
        key = aliases.get(key, key)
        if key not in LANG_REGISTRY:
            raise ValueError(f"unknown language `{item}`; supported: {', '.join(ALL_LANGS)}")
        if key not in selected:
            selected.append(key)
    return selected or list(AUTO_LANGS)


def scan_language(
    lang: str,
    files: dict[str, str],
    *,
    ctx: EngineContext | None = None,
    layer_sink: LayerSink | None = None,
    manifest_index: ManifestIndex | None = None,
    raw_blobs: RawBlobs | None = None,
) -> ScannerResult:
    """Dispatch one language scan with optional context for layer-aware frontends."""
    if lang in SHADER_LANGS or (lang == "csharp" and (ctx is not None or layer_sink is not None)):
        return scan_engine(lang, files, ctx=ctx, layer_sink=layer_sink, raw_blobs=raw_blobs)
    _, scanner = LANG_REGISTRY[lang]
    if layer_sink is None or lang not in ("rust", "python", "jsts"):
        return scanner(files, raw_blobs=raw_blobs)
    return cast(_LayerScannerFn, scanner)(
        files, layer_sink=layer_sink, manifest_index=manifest_index, raw_blobs=raw_blobs,
    )


def scan_files(
    all_files: dict[str, str],
    langs: list[str] | None = None,
    *,
    config: GoodfenceConfig | None = None,
    layer_sink: LayerSink | None = None,
    manifest_index: ManifestIndex | None = None,
    all_repo_paths: frozenset[str] | None = None,
    _source: LayerSnapshot | MemoryInputs | None = None,
    raw_blobs: RawBlobs | None = None,
) -> ScanSnapshot:
    """Scans an in-memory mapping of `{rel_path: source_text}` across enabled language frontends."""
    cfg = config or GoodfenceConfig()
    active_langs = langs if langs is not None else resolve_langs(cfg.languages)
    if _source is None and _needs_engine(active_langs, cfg, layer_sink):
        source = MemoryInputs(all_files, cfg, all_repo_paths, raw_blobs)
        return _scan_layer_snapshot(source, active_langs, cfg, layer_sink, manifest_index)
    ext_to_lang = _ext_to_lang(active_langs)
    layer_langs: set[str] | None = None
    if cfg.layer_rules:
        from goodfence.layers import LAYER_SUPPORTED_LANGS, LayerCollector, MAX_MANIFEST_BYTES

        rules = _scoped_rules(cfg.layer_rules, active_langs)
        layer_langs = {lang for rule in rules for lang in rule.langs}
        paths = frozenset(all_files) if all_repo_paths is None else all_repo_paths
        eligible = _source.eligible_paths if _source is not None else frozenset(all_files)
        if _source is None and "cpp" in layer_langs:
            from goodfence.git_io import _path_is_excluded

            excluded = frozenset(cfg.exclude_dirs) | {".git"}
            globs = cfg.generated_globs + cfg.vendor_globs
            paths = frozenset(p for p in paths if ".git" not in p.split("/") and p.split("/")[0] != ".goodfence")
            eligible = frozenset(p for p in paths if p in all_files and not _path_is_excluded(p, excluded, globs))
        if layer_sink is None:
            layer_sink = LayerCollector(
                cfg.layer_rules, active_langs=active_langs, all_repo_paths=paths,
                excluded_paths=paths - eligible,
                uncovered_files=(path for path in all_files
                                 if (lang := _path_language(path, ext_to_lang)) and (
                                     lang not in LAYER_SUPPORTED_LANGS or lang == "cpp" and not cfg.cpp)),
            )
        if manifest_index is None and layer_langs.intersection(("rust", "python", "jsts")):
            def read_bytes(path: str) -> bytes:
                if path not in all_files:
                    raise LayerInputReadError(path, "missing-input")
                raw = all_files[path].encode("utf-8")
                if len(raw) > MAX_MANIFEST_BYTES:
                    raise LayerInputReadError(path, "manifest-byte-limit", fatal=True)
                if b"\0" in raw:
                    raise LayerInputReadError(path, "nul-byte")
                return raw

            manifest_index = _manifest_index(paths, read_bytes, rules)

    ctx = None
    if _source is not None and _needs_engine(active_langs, cfg, layer_sink):
        from goodfence.layers import engine_context

        ctx = engine_context(_source, cfg, _scoped_rules(cfg.layer_rules, active_langs), validate=False)
        if hasattr(layer_sink, "bind_engine"):
            layer_sink.bind_engine(ctx)
    if layer_sink is not None and manifest_index is not None:
        for err in manifest_index.input_errors:
            layer_sink.record_error(err)

    snap = ScriptSnapshot() if set(active_langs).intersection(SCRIPT_LANGS) else ScanSnapshot()
    cargo_manifests: dict[str, str] = {}
    for rel, src in sorted(all_files.items()):
        ext = posixpath.splitext(rel)[1].lower()
        lang = _path_language(rel, ext_to_lang)
        if not lang or (lang == "cpp" and layer_langs and "cpp" in layer_langs and rel not in eligible):
            continue
        if lang == "rust" and ext == ".toml":
            if posixpath.basename(rel) == "Cargo.toml":
                cargo_manifests[rel] = src
                if layer_sink is not None:
                    layer_sink.note_source(lang, rel)
            continue
        engine = lang in SHADER_LANGS or (lang == "csharp" and (layer_langs is None or lang in layer_langs))
        if layer_sink is not None and not engine and not (lang == "cpp" and cfg.cpp):
            layer_sink.note_source(lang, rel)
        snap.files_by_lang.setdefault(lang, {})[rel] = src
        snap.file_line_counts[rel] = src.count("\n") + (0 if src.endswith("\n") or not src else 1)

    cpp_extracted: dict[str, BlobFacts] = {}
    supp_counter: Counter[str] = Counter()
    for lang in active_langs:
        sink = layer_sink if layer_langs is None or lang in layer_langs else None
        lfiles = snap.files_by_lang.get(lang)
        if lang in SHADER_LANGS or (lang == "csharp" and sink is not None):
            lfiles = lfiles or {}
        elif not lfiles:
            if sink is None or lang != "rust":
                continue
            if not cargo_manifests and (manifest_index is None or not manifest_index.rust_packages):
                continue
            lfiles = {}
        if lang == "rust" and cargo_manifests:
            lfiles = {**lfiles, **cargo_manifests}
        if lang in SCRIPT_LANGS:
            available = _source.eligible_paths if _source is not None else (
                all_repo_paths if all_repo_paths is not None else all_files)
            result = scan_scripts(lang, SCRIPT_SCANNERS[lang].scan, lfiles, config=getattr(cfg, lang),
                                  paths=available, raw_blobs=raw_blobs, layer_sink=sink, snap=snap)
        elif lang == "cpp" and sink is not None and cfg.cpp is not None:
            result = scan_cpp(lfiles, raw_blobs=raw_blobs, layer_facts=cpp_extracted)
        else:
            engine = lang in SHADER_LANGS or (lang == "csharp" and sink is not None)
            result = scan_language(lang, lfiles, ctx=ctx if engine else None, layer_sink=sink,
                                   manifest_index=manifest_index, raw_blobs=raw_blobs)
        funcs, tok_counts, macro_counts, graphs, supps = result
        snap.functions.extend(funcs)
        snap.file_token_counts.update(tok_counts)
        snap.file_macro_counts.update(macro_counts)
        snap.graphs.update(graphs)
        snap.suppressions.extend(supps)
        for pkg, graph in graphs.items():
            supp_counter.setdefault(pkg, 0)
            if graph.parse_skipped:
                snap.parse_skipped[pkg] = list(graph.parse_skipped)
            if graph.cross_shard_edges:
                snap.cross_shard_edges[pkg] = list(graph.cross_shard_edges)
        for hit in supps:
            supp_counter[hit.package] += 1

    if layer_langs and "cpp" in layer_langs:
        from goodfence.langs._cpp_resolve import scan_cpp_layers

        if cfg.cpp is None:
            raise ValueError("missing layers.cpp configuration")

        def read_cpp(batch):
            if _source is None:
                for path in batch:
                    yield path, all_files.get(path)
            else:
                yield from _source.source_bytes(batch)

        scan_cpp_layers(cfg.cpp, rules, layer_sink, paths=paths, eligible=eligible,
                        blocked=_source.blocked if _source is not None else {}, read=read_cpp,
                        raw_blobs=raw_blobs or {}, extracted=cpp_extracted)
    snap.suppression_counts = dict(sorted(supp_counter.items()))
    if layer_sink is not None:
        snap.layers = layer_sink.finish()
    return snap


def _needs_engine(langs, cfg, sink):
    return bool(set(langs).intersection(SHADER_LANGS)) or (
        "csharp" in langs and (any("csharp" in rule.langs for rule in cfg.layer_rules)
                              or sink is not None and not cfg.layer_rules)
    )


def scan_repository(
    repo: Path,
    langs: list[str] | None = None,
    *,
    config: GoodfenceConfig | None = None,
    layer_sink: LayerSink | None = None,
    manifest_index: ManifestIndex | None = None,
    tree_oid: str | None = None,
) -> ScanSnapshot:
    """Scan the worktree or a specific Git tree under the supplied config."""
    cfg = config or GoodfenceConfig()
    active_langs = langs if langs is not None else resolve_langs(cfg.languages)
    if cfg.layer_rules or _needs_engine(active_langs, cfg, layer_sink):
        from goodfence.layers import LayerSnapshot

        try:
            source = LayerSnapshot(repo, cfg, tree_oid=tree_oid)
            return _scan_layer_snapshot(source, active_langs, cfg, layer_sink, manifest_index)
        except LayerInputReadError as exc:
            raise ValueError(str(exc)) from exc
        except (RecursionError, MemoryError) as exc:
            raise ValueError("layer scan resource limit exceeded") from exc
    raw_blobs: dict[str, RawBlob] = {}
    extensions = frozenset(_ext_to_lang(active_langs))
    exclusions = dict(exclude_dirs=cfg.exclude_dirs, generated_globs=cfg.generated_globs, vendor_globs=cfg.vendor_globs)
    if tree_oid is None:
        all_files = walk_repo_files(repo, extensions, raw_blobs=raw_blobs, **exclusions)
    else:
        all_files, err = walk_tree_files(repo, tree_oid, extensions, raw_blobs=raw_blobs, **exclusions)
        if err:
            raise ValueError(err)
    return scan_files(
        all_files, active_langs, config=cfg, layer_sink=layer_sink, manifest_index=manifest_index, raw_blobs=raw_blobs,
    )


def _scan_layer_snapshot(
    source: LayerSnapshot | MemoryInputs, langs: list[str], cfg: GoodfenceConfig,
    layer_sink: LayerSink | None, manifest_index: ManifestIndex | None,
) -> ScanSnapshot:
    from goodfence.layers import (
        LAYER_SUPPORTED_LANGS, LayerCollector, decode_layer_source,
    )

    exts = _ext_to_lang(langs)
    rules = _scoped_rules(cfg.layer_rules, langs)
    source_langs = {
        path: lang for path in source.eligible_paths if (lang := _path_language(path, exts))
    }
    if layer_sink is None and cfg.layer_rules:
        report_exts = _ext_to_lang(resolve_langs(cfg.languages))
        layer_sink = LayerCollector(
            cfg.layer_rules, active_langs=langs, all_repo_paths=source.all_repo_paths,
            excluded_paths=source.all_repo_paths - source.eligible_paths,
            uncovered_files=(path for path in source.eligible_paths
                             if (lang := _path_language(path, report_exts)) and (
                                 lang not in LAYER_SUPPORTED_LANGS or lang == "cpp" and not cfg.cpp)),
        )
    listing_exts = exts.copy()
    if cfg.cpp and "cpp" in langs:
        listing_exts.update(dict.fromkeys(_cfg.CPP_LAYER_ONLY, "cpp"))
    if layer_sink is not None:
        source.record_listing_errors(layer_sink, rules, lambda path: _path_language(path, listing_exts))
    for path, issue in sorted(source.blocked.items()):
        lang = _path_language(path, listing_exts)
        if lang in SHADER_LANGS and not any(lang in rule.langs for rule in rules) and not source.excluded(path):
            raise LayerInputReadError(path, issue)
        if (lang == "wgsl" or lang == "csharp" and not (cfg.engine.csharp.unity and unity_ignored(path))):
            if layer_sink is not None and any(lang in rule.langs for rule in rules):
                layer_sink.record_error(LayerInputError("", lang, path, issue))
    if manifest_index is None and any({"rust", "python", "jsts"}.intersection(r.langs) for r in rules):
        manifest_index = _manifest_index(source.all_repo_paths, source.read_bytes, rules)
        if source.fatal_error is not None:
            raise source.fatal_error
    rules_by_lang = {lang: tuple(rule for rule in rules if lang in rule.langs) for lang in langs}
    files: dict[str, str] = {}
    raw_blobs: dict[str, RawBlob] = {}
    for path, raw in source.source_bytes(source_langs):
        lang = source_langs[path]
        ignored = lang == "csharp" and cfg.engine.csharp.unity and unity_ignored(path)
        if lang in SHADER_LANGS or rules_by_lang[lang] and lang not in ("cpp", *SCRIPT_LANGS) and not ignored:
            try:
                files[path] = decode_layer_source(raw, lang, path, raw_blobs=raw_blobs)
                continue
            except LayerInputReadError as exc:
                if lang in SHADER_LANGS or lang == "csharp":
                    if not rules_by_lang[lang]:
                        raise
                    layer_sink.record_error(LayerInputError("", lang, path, exc.cause))
                    continue
                affected = [rule for rule in rules_by_lang[lang] if (
                    _cfg.matches_any_glob(path, rule.from_globs) and not _cfg.matches_any_glob(path, rule.except_from)
                ) or _cfg.matches_any_glob(path, rule.to_globs)]
                for rule in affected:
                    layer_sink.record_error(LayerInputError(rule.id, lang, path, exc.cause))
                if affected:
                    continue
        files[path] = decode_legacy_source(
            raw, path, tree=source.tree_oid is not None, raw_blobs=raw_blobs,
            strict_ok=lang == "cpp" or not rules_by_lang[lang],
        )
    snap = scan_files(files, langs, config=cfg, layer_sink=layer_sink, manifest_index=manifest_index,
                      all_repo_paths=source.all_repo_paths, raw_blobs=raw_blobs, _source=source)
    source.verify()
    return snap
