"""Polyglot language registry and unified repository scanner."""

from __future__ import annotations

import posixpath
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Protocol, cast

from goodfence import config as _cfg
from goodfence.agent.safeio import LayerInputReadError
from goodfence.config import GoodfenceConfig
from goodfence.git_io import walk_repo_files, walk_tree_files
from goodfence.langs.cpp import CPP_EXTS, scan_cpp
from goodfence.langs.csharp import CSHARP_EXTS, scan_csharp
from goodfence.langs.jsts import JSTS_EXTS, scan_jsts
from goodfence.langs.mobile import MOBILE_EXTS, scan_mobile
from goodfence.langs.python import PYTHON_EXTS, scan_python
from goodfence.langs.rust import RUST_EXTS, scan_rust
from goodfence.model import (
    FuncInfo, LayerInputError, LayerRule, LayerSink, ManifestIndex, PackageGraph, ScanSnapshot, SuppressionHit,
)

ScannerResult = tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]
ScannerFn = Callable[[dict[str, str]], ScannerResult]


class _LayerScannerFn(Protocol):
    def __call__(
        self,
        files: dict[str, str],
        /,
        *,
        layer_sink: LayerSink | None = None,
        manifest_index: ManifestIndex | None = None,
    ) -> ScannerResult: ...


LANG_REGISTRY: dict[str, tuple[frozenset[str], ScannerFn]] = {
    "rust": (RUST_EXTS, scan_rust),
    "python": (PYTHON_EXTS, scan_python),
    "cpp": (CPP_EXTS, scan_cpp),
    "csharp": (CSHARP_EXTS, scan_csharp),
    "jsts": (JSTS_EXTS, scan_jsts),
    "mobile": (MOBILE_EXTS, scan_mobile),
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


def resolve_langs(langs_spec: str | list[str] | None) -> list[str]:
    """Parses `'auto'` or comma-separated language names into validated frontend keys."""
    if langs_spec is None or langs_spec == "auto" or langs_spec == ["auto"]:
        return list(ALL_LANGS)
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
    return selected or list(ALL_LANGS)


def scan_language(
    lang: str,
    files: dict[str, str],
    *,
    layer_sink: LayerSink | None = None,
    manifest_index: ManifestIndex | None = None,
) -> ScannerResult:
    """Dispatch one language scan with optional context for layer-aware frontends."""
    _, scanner = LANG_REGISTRY[lang]
    if layer_sink is None or lang not in ("rust", "python", "jsts"):
        return scanner(files)
    return cast(_LayerScannerFn, scanner)(files, layer_sink=layer_sink, manifest_index=manifest_index)


def scan_files(
    all_files: dict[str, str],
    langs: list[str] | None = None,
    *,
    config: GoodfenceConfig | None = None,
    layer_sink: LayerSink | None = None,
    manifest_index: ManifestIndex | None = None,
    all_repo_paths: frozenset[str] | None = None,
) -> ScanSnapshot:
    """Scans an in-memory mapping of `{rel_path: source_text}` across enabled language frontends."""
    cfg = config or GoodfenceConfig()
    active_langs = langs if langs is not None else resolve_langs(cfg.languages if isinstance(cfg.languages, str) else list(cfg.languages))
    ext_to_lang = _ext_to_lang(active_langs)
    layer_langs: set[str] | None = None
    if cfg.layer_rules:
        from goodfence.layers import LAYER_SUPPORTED_LANGS, LayerCollector, MAX_MANIFEST_BYTES

        rules = _scoped_rules(cfg.layer_rules, active_langs)
        layer_langs = {lang for rule in rules for lang in rule.langs}
        paths = frozenset(all_files) if all_repo_paths is None else all_repo_paths
        if layer_sink is None:
            layer_sink = LayerCollector(
                cfg.layer_rules, active_langs=active_langs, all_repo_paths=paths,
                excluded_paths=paths.difference(all_files),
                uncovered_files=(path for path in all_files
                                 if (lang := _path_language(path, ext_to_lang)) and lang not in LAYER_SUPPORTED_LANGS),
            )
        if manifest_index is None and rules:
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

    if layer_sink is not None and manifest_index is not None:
        for err in manifest_index.input_errors:
            layer_sink.record_error(err)

    snap = ScanSnapshot()
    cargo_manifests: dict[str, str] = {}
    for rel, src in sorted(all_files.items()):
        ext = posixpath.splitext(rel)[1].lower()
        lang = ext_to_lang.get(ext)
        if lang is None:
            continue
        if lang == "rust" and ext == ".toml":
            if posixpath.basename(rel) == "Cargo.toml":
                cargo_manifests[rel] = src
                if layer_sink is not None:
                    layer_sink.note_source(lang, rel)
            continue
        if layer_sink is not None:
            layer_sink.note_source(lang, rel)
        snap.files_by_lang.setdefault(lang, {})[rel] = src
        snap.file_line_counts[rel] = src.count("\n") + (0 if src.endswith("\n") or not src else 1)

    supp_counter: Counter[str] = Counter()
    for lang in active_langs:
        sink = layer_sink if layer_langs is None or lang in layer_langs else None
        lfiles = snap.files_by_lang.get(lang)
        if not lfiles:
            if sink is None or lang != "rust":
                continue
            if not cargo_manifests and (manifest_index is None or not manifest_index.rust_packages):
                continue
            lfiles = {}
        if lang == "rust" and cargo_manifests:
            lfiles = {**lfiles, **cargo_manifests}
        funcs, tok_counts, macro_counts, graphs, supps = scan_language(
            lang, lfiles, layer_sink=sink, manifest_index=manifest_index,
        )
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

    snap.suppression_counts = dict(sorted(supp_counter.items()))
    if layer_sink is not None:
        snap.layers = layer_sink.finish()
    return snap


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
    active_langs = langs if langs is not None else resolve_langs(cfg.languages if isinstance(cfg.languages, str) else list(cfg.languages))
    if cfg.layer_rules:
        try:
            return _scan_layer_snapshot(repo, active_langs, cfg, tree_oid, layer_sink, manifest_index)
        except LayerInputReadError as exc:
            raise ValueError(str(exc)) from exc
        except (RecursionError, MemoryError) as exc:
            raise ValueError("layer scan resource limit exceeded") from exc
    extensions = frozenset(_ext_to_lang(active_langs))
    exclusions = dict(exclude_dirs=cfg.exclude_dirs, generated_globs=cfg.generated_globs, vendor_globs=cfg.vendor_globs)
    if tree_oid is None:
        all_files = walk_repo_files(repo, extensions, **exclusions)
    else:
        all_files, err = walk_tree_files(repo, tree_oid, extensions, **exclusions)
        if err:
            raise ValueError(err)
    return scan_files(
        all_files, active_langs, config=cfg, layer_sink=layer_sink, manifest_index=manifest_index,
    )


def _scan_layer_snapshot(
    repo: Path, langs: list[str], cfg: GoodfenceConfig, tree_oid: str | None,
    layer_sink: LayerSink | None, manifest_index: ManifestIndex | None,
) -> ScanSnapshot:
    from goodfence.layers import (
        LAYER_SUPPORTED_LANGS, LayerCollector, LayerSnapshot, decode_layer_source,
    )

    source = LayerSnapshot(repo, cfg, tree_oid=tree_oid)
    exts = _ext_to_lang(langs)
    rules = _scoped_rules(cfg.layer_rules, langs)
    source_langs = {
        path: lang for path in source.eligible_paths if (lang := _path_language(path, exts))
    }
    if layer_sink is None:
        report_exts = _ext_to_lang(resolve_langs(cfg.languages if isinstance(cfg.languages, str) else list(cfg.languages)))
        layer_sink = LayerCollector(
            cfg.layer_rules, active_langs=langs, all_repo_paths=source.all_repo_paths,
            excluded_paths=source.all_repo_paths - source.eligible_paths,
            uncovered_files=(path for path in source.eligible_paths
                             if (lang := _path_language(path, report_exts)) and lang not in LAYER_SUPPORTED_LANGS),
        )
    source.record_listing_errors(layer_sink, rules, lambda path: _path_language(path, exts))
    if manifest_index is None and rules:
        manifest_index = _manifest_index(source.all_repo_paths, source.read_bytes, rules)
        if source.fatal_error is not None:
            raise source.fatal_error
    rules_by_lang = {lang: tuple(rule for rule in rules if lang in rule.langs) for lang in langs}
    files: dict[str, str] = {}
    for path, raw in source.source_bytes(source_langs):
        lang = source_langs[path]
        if rules_by_lang[lang]:
            try:
                files[path] = decode_layer_source(raw, lang, path)
                continue
            except LayerInputReadError as exc:
                affected = [rule for rule in rules_by_lang[lang] if (
                    _cfg.matches_any_glob(path, rule.from_globs) and not _cfg.matches_any_glob(path, rule.except_from)
                ) or _cfg.matches_any_glob(path, rule.to_globs)]
                for rule in affected:
                    layer_sink.record_error(LayerInputError(rule.id, lang, path, exc.cause))
                if affected:
                    continue
        legacy_text = raw.decode("utf-8", errors="replace")
        files[path] = legacy_text if tree_oid is not None else legacy_text.replace("\r\n", "\n").replace("\r", "\n")
    snap = scan_files(files, langs, config=cfg, layer_sink=layer_sink, manifest_index=manifest_index,
                      all_repo_paths=source.all_repo_paths)
    source.verify()
    return snap
