"""Polyglot language registry and unified repository scanner."""

from __future__ import annotations

import posixpath
from collections import Counter
from pathlib import Path
from typing import Callable

from goodfence.config import GoodfenceConfig
from goodfence.git_io import walk_repo_files
from goodfence.langs.cpp import CPP_EXTS, scan_cpp
from goodfence.langs.csharp import CSHARP_EXTS, scan_csharp
from goodfence.langs.jsts import JSTS_EXTS, scan_jsts
from goodfence.langs.mobile import MOBILE_EXTS, scan_mobile
from goodfence.langs.python import PYTHON_EXTS, scan_python
from goodfence.langs.rust import RUST_EXTS, scan_rust
from goodfence.model import FuncInfo, PackageGraph, ScanSnapshot, SuppressionHit

ScannerFn = Callable[
    [dict[str, str]],
    tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]],
]

LANG_REGISTRY: dict[str, tuple[frozenset[str], ScannerFn]] = {
    "rust": (RUST_EXTS, scan_rust),
    "python": (PYTHON_EXTS, scan_python),
    "cpp": (CPP_EXTS, scan_cpp),
    "csharp": (CSHARP_EXTS, scan_csharp),
    "jsts": (JSTS_EXTS, scan_jsts),
    "mobile": (MOBILE_EXTS, scan_mobile),
}

ALL_LANGS: tuple[str, ...] = tuple(LANG_REGISTRY.keys())


def resolve_langs(langs_spec: str | list[str] | None) -> list[str]:
    """Parses `'auto'` or comma-separated language names into validated frontend keys."""
    if langs_spec is None or langs_spec == "auto" or langs_spec == ["auto"]:
        return list(ALL_LANGS)
    raw = langs_spec.split(",") if isinstance(langs_spec, str) else list(langs_spec)
    selected: list[str] = []
    aliases = {"ts": "jsts", "js": "jsts", "c++": "cpp", "c": "cpp", "cs": "csharp", "swift": "mobile", "kotlin": "mobile", "py": "python", "rs": "rust"}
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


def scan_files(
    all_files: dict[str, str],
    langs: list[str] | None = None,
    *,
    config: GoodfenceConfig | None = None,
) -> ScanSnapshot:
    """Scans an in-memory mapping of `{rel_path: source_text}` across enabled language frontends."""
    cfg = config or GoodfenceConfig()
    active_langs = langs if langs is not None else resolve_langs(cfg.languages if isinstance(cfg.languages, str) else list(cfg.languages))
    ext_to_lang: dict[str, str] = {}
    for lang in active_langs:
        exts, _ = LANG_REGISTRY[lang]
        for ext in exts:
            ext_to_lang[ext] = lang

    snap = ScanSnapshot()
    for rel, src in sorted(all_files.items()):
        ext = posixpath.splitext(rel)[1].lower()
        lang = ext_to_lang.get(ext)
        if lang is None:
            continue
        snap.files_by_lang.setdefault(lang, {})[rel] = src
        snap.file_line_counts[rel] = src.count("\n") + (0 if src.endswith("\n") or not src else 1)

    supp_counter: Counter[str] = Counter()
    for lang in active_langs:
        lfiles = snap.files_by_lang.get(lang)
        if not lfiles:
            continue
        _, scanner = LANG_REGISTRY[lang]
        funcs, tok_counts, macro_counts, graphs, supps = scanner(lfiles)
        snap.functions.extend(funcs)
        snap.file_token_counts.update(tok_counts)
        snap.file_macro_counts.update(macro_counts)
        snap.graphs.update(graphs)
        snap.suppressions.extend(supps)
        for pkg in graphs:
            supp_counter.setdefault(pkg, 0)
        for hit in supps:
            supp_counter[hit.package] += 1

    snap.suppression_counts = dict(sorted(supp_counter.items()))
    return snap


def scan_repository(
    repo: Path,
    langs: list[str] | None = None,
    *,
    config: GoodfenceConfig | None = None,
) -> ScanSnapshot:
    """Scans all matching source files in `repo` across enabled language frontends."""
    cfg = config or GoodfenceConfig()
    active_langs = langs if langs is not None else resolve_langs(cfg.languages if isinstance(cfg.languages, str) else list(cfg.languages))
    ext_to_lang: dict[str, str] = {}
    for lang in active_langs:
        exts, _ = LANG_REGISTRY[lang]
        for ext in exts:
            ext_to_lang[ext] = lang

    all_files = walk_repo_files(
        repo,
        frozenset(ext_to_lang.keys()),
        exclude_dirs=cfg.exclude_dirs,
        generated_globs=cfg.generated_globs,
        vendor_globs=cfg.vendor_globs,
    )
    return scan_files(all_files, active_langs, config=cfg)
