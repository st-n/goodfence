"""Canonical `facts/1` parity oracle emitter, stream comparator, and CLI entrypoint."""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import posixpath
import sys
from typing import Any

from goodfence.blob_facts import RawBlob, decode_legacy_source
from goodfence.config import GoodfenceConfig, load_config
from goodfence.config_values import SCRIPT_LANGS, SHADER_LANGS
from goodfence.git_io import walk_repo_files, walk_tree_files
from goodfence.langs._cfamily import is_test_path, lex_cfamily, match_delim
from goodfence.langs._cfamily_lex import TYPESCRIPT_EXTS
from goodfence.langs.cpp import cpp_dialect
from goodfence.langs.jsts import JSX_EXTS
from goodfence.langs.python import _is_test_py, _runtime_blocks
from goodfence.langs.registry import _ext_to_lang, _needs_engine, _path_language, resolve_langs, scan_files, scan_repository
from goodfence.langs.rust import _is_test_rs, lex_rust
from goodfence.langs.shaders import shader_tokens
from goodfence.layers import LayerSnapshot
from goodfence.lease import serialize_lease_path
from goodfence.model import DETECTOR_VERSION, LEGACY_DETECTOR, Finding, FuncInfo, ScanSnapshot
from goodfence.ratchet import scan_diff_test_skips
from goodfence.review.storage import write_in_place
from goodfence.sarif import report_path, safe_display_text
from goodfence.script_ratchet import ScriptSnapshot, script_rows

FACTS_SCHEMA_VERSION = "facts/1"
_HEADER_KEYS = ("record", "schema", "python_version", "detector_version", "repo_mode", "file_count")
_FILE_KEYS = frozenset("record path role language content_sha256 line_count token_count imports edges skips suppressions functions errors".split())
_BUNDLE_KEYS = ("touched_set", "findings", "exit_code", "review_dry_run")
_FINDING_KEYS = ("severity", "rule", "file", "line", "symbol", "expected", "actual", "detail", "anchor")


@dataclass(frozen=True, slots=True)
class FactMismatch:
    """One field-level or structural mismatch between two `facts/1` streams."""

    scope: str
    path: str | None
    field: str
    lhs: object
    rhs: object


@dataclass(frozen=True, slots=True)
class FactDiffReport:
    """Exact comparison result between two `facts/1` JSONL streams."""

    equal: bool
    first: FactMismatch | None
    mismatches: tuple[FactMismatch, ...]
    lhs_file_count: int
    rhs_file_count: int

    def summary(self) -> str:
        if self.equal:
            return f"facts/1 MATCH ({self.lhs_file_count} files)"
        f = self.first
        where = f"{f.scope}:{f.path}:{f.field}" if f and f.path else (f"{f.scope}:{f.field}" if f else "unknown")
        return f"facts/1 MISMATCH ({len(self.mismatches)} diffs; lhs={self.lhs_file_count}, rhs={self.rhs_file_count}; first={where})"


def _cjson(value: object) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def _raw_key(path: str) -> bytes:
    return path.encode("utf-8", "surrogateescape")


def _line_count(text: str) -> int:
    return text.count("\n") + (0 if text.endswith("\n") or not text else 1)


def _file_lang(rel: str, ext_map: Mapping[str, str]) -> str:
    lang = _path_language(rel, ext_map)
    return ("swift" if rel.lower().endswith(".swift") else "kotlin") if lang == "mobile" else lang


def _file_role(rel: str, lang: str) -> str:
    if (lang == "rust" and posixpath.basename(rel) == "Cargo.toml") or rel.lower().endswith(".psd1"):
        return "manifest"
    return "test" if (_is_test_py(rel) if lang == "python" else _is_test_rs(rel) if lang == "rust" else is_test_path(rel)) else "production"


def _end_lines(lang: str, rel: str, src: str, funcs: Sequence[FuncInfo]) -> dict[str, int]:
    if not funcs:
        return {}
    if lang == "python":
        try:
            tree = ast.parse(src)
        except (SyntaxError, RecursionError):
            return {}
        ends, seen = {}, Counter()

        def walk(nodes: list[ast.stmt], scope: str = "") -> None:
            for node in nodes:
                if isinstance(node, ast.ClassDef):
                    walk(node.body, f"{scope}::{node.name}" if scope else node.name)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    base = f"::{scope}::{node.name}" if scope else f"::{node.name}"
                    seen[base] += 1
                    ends[f"{base}#{seen[base]}" if seen[base] > 1 else base] = int(getattr(node, "end_lineno", None) or node.lineno)
                else:
                    for block in _runtime_blocks(node):
                        walk(block, scope)

        walk(tree.body)
        return ends

    ext = posixpath.splitext(rel)[1].lower()
    if lang == "rust":
        code = [t for t in lex_rust(src) if t.kind != "COMMENT"]
    elif lang in SHADER_LANGS:
        try:
            code = [t for t in shader_tokens(lang, src) if t.kind not in ("COMMENT", "PREPROC")]
        except ValueError:
            return {}
    else:
        kw = {
            "cpp": {"cpp_raw_strings": cpp_dialect(rel) != "c", "preproc_lines": True},
            "csharp": {"csharp_strings": True, "preproc_lines": True},
            "jsts": {"template_strings": True, "single_quote_string": True, "js_regex_literals": True,
                     "jsx": ext in JSX_EXTS, "typescript": ext in TYPESCRIPT_EXTS},
            "swift": {"nested_block_comments": True, "swift_strings": True},
            "kotlin": {"nested_block_comments": True, "kotlin_strings": True},
        }.get(lang, {})
        code = [t for t in lex_cfamily(src, **kw) if t.kind not in ("COMMENT", "PREPROC")]
    out, n = {}, len(code)
    for fn in funcs:
        idx, end_ln = next((k for k in range(n) if code[k].line >= fn.line), n), fn.line
        for j in range(idx, n):
            if code[j].raw in ("{", ";"):
                end_ln = max(fn.line, code[match_delim(code, j)].line) if code[j].raw == "{" else code[j].line
                break
        out[fn.fn_id] = end_ln
    return out


def _body_digest(fn: FuncInfo, detector: str) -> tuple[int, str]:
    h, total, legacy_py = sha256(), 0, detector == LEGACY_DETECTOR and fn.lang == "python"
    for stmt in fn.stmts:
        w = len(stmt.norm_tokens) if legacy_py else stmt.token_count
        total += w
        h.update(_cjson([stmt.key.hex(), w, list(stmt.norm_tokens)]).encode("ascii") + b"\n")
    return total, h.hexdigest()


def _scan_inputs(
    repo: Path | None, files: Mapping[str, bytes | str] | None, active_langs: list[str],
    cfg: GoodfenceConfig, tree_oid: str | None,
) -> tuple[ScanSnapshot, dict[str, bytes], dict[str, str], dict[str, str]]:
    ext_map = _ext_to_lang(active_langs)
    if files is not None:
        raw_by, text_by, raw_blobs = {}, {}, {}
        for rel in sorted(files, key=_raw_key):
            raw = files[rel] if isinstance(files[rel], bytes) else files[rel].encode("utf-8", "surrogatepass")
            raw_by[rel], text_by[rel] = raw, decode_legacy_source(raw, rel, tree=False, raw_blobs=raw_blobs)
        return scan_files(text_by, active_langs, config=cfg, raw_blobs=raw_blobs), raw_by, text_by, {}
    assert repo is not None
    if cfg.layer_rules or _needs_engine(active_langs, cfg, None):
        snap = scan_repository(repo, active_langs, config=cfg, tree_oid=tree_oid)
        source = LayerSnapshot(repo, cfg, tree_oid=tree_oid)
        raw_by = dict(source.source_bytes({p for p in source.eligible_paths if _path_language(p, ext_map)}))
        text_by = {rel: txt for lf in snap.files_by_lang.values() for rel, txt in lf.items()}
        return snap, raw_by, text_by, {r: i for r, i in source.blocked.items() if _path_language(r, ext_map)}
    raw_blobs: dict[str, RawBlob] = {}
    excl = dict(exclude_dirs=cfg.exclude_dirs, generated_globs=cfg.generated_globs, vendor_globs=cfg.vendor_globs)
    if tree_oid is None:
        all_files = walk_repo_files(repo, frozenset(ext_map), raw_blobs=raw_blobs, **excl)
    else:
        all_files, err = walk_tree_files(repo, tree_oid, frozenset(ext_map), raw_blobs=raw_blobs, **excl)
        if err:
            raise ValueError(err)
    return scan_files(all_files, active_langs, config=cfg, raw_blobs=raw_blobs), {
        rel: raw for rel, (raw, _) in raw_blobs.items()
    }, dict(all_files), {}


def collect_facts(
    repo: Path | str | None = None, *, files: Mapping[str, bytes | str] | None = None,
    langs: Sequence[str] | str | None = None, config: GoodfenceConfig | None = None,
    detector: str = DETECTOR_VERSION, tree_oid: str | None = None, repo_mode: str | None = None,
    include_skips: bool = True, touched_set: Sequence[str] | None = None,
    findings: Sequence[Finding | Mapping[str, object]] | None = None,
    exit_code: int | None = None, review_dry_run: Mapping[str, object] | None = None,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    """Extract canonical `facts/1` header and byte-sorted per-file records."""
    if (repo is None) == (files is None):
        raise ValueError("specify exactly one of `repo` or `files`")
    repo_path = Path(repo).resolve() if repo is not None else None
    if config is None and repo_path is not None:
        cfg, err = load_config(repo_path)
        if err or cfg is None:
            raise ValueError(err or "failed to load goodfence config")
    else:
        cfg = config or GoodfenceConfig()
    active_langs = resolve_langs(langs if langs is not None else cfg.languages)
    ext_map = _ext_to_lang(active_langs)
    snap, raw_by, text_by, blocked = _scan_inputs(repo_path, files, active_langs, cfg, tree_oid)

    imports_by: dict[str, set[tuple[str, str, str, str, int]]] = defaultdict(set)
    edges_by: dict[str, list[dict[str, object]]] = defaultdict(list)
    errors_by: dict[str, list[dict[str, object]]] = defaultdict(list)
    supps_by: dict[str, list[dict[str, object]]] = defaultdict(list)
    funcs_by: dict[str, list[FuncInfo]] = defaultdict(list)
    for pkg, g in snap.graphs.items():
        for (a, b), (rel, ln) in g.edge_sites.items():
            imports_by[rel].add(("graph", pkg, a, b, ln))
        for (a, b), (rel, ln) in g.cross_shard_sites.items():
            imports_by[rel].add(("cross_shard", pkg, a, b, ln))
    if snap.layers is not None:
        for key, rec in sorted(snap.layers.edge_records.items()):
            edges_by[key.source].append({"rule": key.rule, "kind": key.kind, "target": key.target,
                                         "sites": sorted([s.line, s.offset, s.form, s.provenance] for s in rec.sites)})
        for err in snap.layers.input_errors:
            errors_by[err.input_path].append({"cause": err.cause, "line": err.line, "rule": err.rule_id, "detail": err.detail})
    for pkg, skipped in sorted(snap.parse_skipped.items()):
        for rel in skipped:
            errors_by[rel].append({"cause": "parse-skipped", "line": None, "rule": "", "detail": pkg})
    for rel, issue in sorted(blocked.items()):
        errors_by[rel].append({"cause": issue, "line": None, "rule": "", "detail": "blocked-input"})
    for h in snap.suppressions:
        supps_by[h.rel_path].append({"line": h.line, "kind": h.kind, "lint": h.lint, "package": h.package})
        if h.kind == "tokenize-error":
            errors_by[h.rel_path].append({"cause": "tokenize-error", "line": h.line, "rule": "", "detail": h.lint})
    for fn in snap.functions:
        funcs_by[fn.rel_path].append(fn)

    all_paths = sorted({p for p in (raw_by | text_by | blocked) if _file_lang(p, ext_map)}, key=lambda p: _raw_key(serialize_lease_path(p)))
    skips_by: dict[str, list[dict[str, object]]] = defaultdict(list)
    if include_skips and raw_by:
        heads = {rel: raw_by[rel] for rel in all_paths if rel in raw_by and _file_lang(rel, ext_map) not in SCRIPT_LANGS}
        added = {rel: [(ln, "") for ln in range(1, max(_line_count(raw.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")), 1) + 1)]
                 for rel, raw in heads.items()}
        for f in scan_diff_test_skips(added, head_sources=heads):
            skips_by[f.file].append({"rule": f.rule, "line": f.line, "symbol": f.symbol, "actual": f.actual})

    if isinstance(snap, ScriptSnapshot):
        script_rows(snap, errors_by, skips_by, include_skips)
    records: list[dict[str, object]] = []
    for rel in all_paths:
        lang, raw = _file_lang(rel, ext_map), raw_by.get(rel, b"")
        src = text_by[rel] if rel in text_by else raw.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
        file_funcs = funcs_by.get(rel, [])
        ends = snap.ends if isinstance(snap, ScriptSnapshot) and rel in snap.scripts else _end_lines(lang, rel, src, file_funcs)
        fn_rows = sorted(
            ({"symbol": (sym := fn.fn_id[len(rel):] if fn.fn_id.startswith(rel) else fn.fn_id), "start_line": fn.line,
              "end_line": max(fn.line, ends.get(sym if lang == "python" else fn.fn_id, fn.line)),
              "statement_count": len(fn.stmts), "body_tokens": fn.body_tokens,
              "clone_weight": (wd := _body_digest(fn, detector))[0], "body_digest": wd[1]} for fn in file_funcs),
            key=lambda r: (r["symbol"], r["start_line"], r["end_line"], r["body_digest"]),
        )
        records.append({
            "record": "file", "path": serialize_lease_path(rel), "role": _file_role(rel, lang), "language": lang,
            "content_sha256": sha256(raw).hexdigest(), "line_count": snap.file_line_counts.get(rel, _line_count(src)),
            "token_count": snap.file_token_counts.get(rel, 0),
            "imports": [list(x) for x in sorted(imports_by.get(rel, ()))],
            "edges": sorted(edges_by.get(rel, []), key=lambda e: (e["rule"], e["kind"], e["target"], e["sites"])),
            "skips": sorted(skips_by.get(rel, []), key=lambda s: (s["rule"], s["line"], s["symbol"], s["actual"])),
            "suppressions": sorted(supps_by.get(rel, []), key=lambda s: (s["line"], s["kind"], s["lint"], s["package"])),
            "functions": fn_rows,
            "errors": sorted(errors_by.get(rel, []), key=lambda e: (e["cause"], -1 if e["line"] is None else int(e["line"]), e["rule"], e["detail"])),
        })

    header: dict[str, object] = {
        "record": "header", "schema": FACTS_SCHEMA_VERSION, "python_version": ".".join(map(str, sys.version_info[:3])),
        "detector_version": detector, "repo_mode": repo_mode or ("memory" if files is not None else cfg.mode), "file_count": len(records),
    }
    if touched_set is not None:
        header["touched_set"] = sorted({serialize_lease_path(p) for p in touched_set}, key=_raw_key)
    if findings is not None:
        rows = [({**f.to_dict(), "anchor": f.anchor} if isinstance(f, Finding) else
                 {k: (int(f.get(k, 0)) if k == "line" else str(f.get(k, ""))) for k in _FINDING_KEYS}) for f in findings]
        header["findings"] = sorted(rows, key=lambda f: (0 if f["severity"] == "HARD FAIL" else 1, f["rule"], f["file"], f["line"], f["symbol"], f["anchor"]))
    if exit_code is not None:
        header["exit_code"] = int(exit_code)
    if review_dry_run is not None:
        header["review_dry_run"] = {"digest": str(review_dry_run.get("digest", "")),
                                    "omissions": sorted((dict(o) for o in review_dry_run.get("omissions", ())), key=_cjson)}
    return header, records


def dump_facts_jsonl(*args: Any, **kwargs: Any) -> str:
    """Emit a deterministic, canonical `facts/1` JSONL string."""
    header, records = collect_facts(*args, **kwargs)
    return "\n".join(_cjson(row) for row in (header, *records)) + "\n"


def _parse_stream(jsonl: str, side: str) -> tuple[dict[str, Any], dict[str, dict[str, Any]], list[FactMismatch]]:
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError(f"{side} duplicate JSON key")
        return obj

    def invalid(value):
        raise ValueError(f"{side} invalid JSON constant {value}")

    decode = json.JSONDecoder(object_pairs_hook=unique, parse_constant=invalid).decode
    lines = iter(jsonl.splitlines())
    header = decode(next(lines, ""))
    if (not isinstance(header, dict) or header.get("record") != "header"
            or not set(_HEADER_KEYS) <= header.keys() <= set(_HEADER_KEYS + _BUNDLE_KEYS)):
        raise ValueError(f"{side} facts stream invalid header record")
    mismatches, files, prev_key = [], {}, None
    for idx, line in enumerate(lines, start=2):
        rec = decode(line)
        if not isinstance(rec, dict) or rec.keys() != _FILE_KEYS or rec["record"] != "file" or not isinstance(rec["path"], str):
            raise ValueError(f"{side} facts stream invalid file record at line {idx}")
        path, key = rec["path"], _raw_key(rec["path"])
        if path in files:
            mismatches.append(FactMismatch("paths", path, f"duplicate_path_{side}", path, path))
        elif prev_key is not None and key < prev_key:
            mismatches.append(FactMismatch("paths", path, f"unsorted_path_{side}", prev_key.decode("utf-8", "replace"), path))
        prev_key, files[path] = key, rec
    if type(header["file_count"]) is not int or header["file_count"] != len(files):
        mismatches.append(FactMismatch("header", None, f"file_count_consistency_{side}", header.get("file_count"), len(files)))
    return header, files, mismatches


def compare_fact_streams(lhs_jsonl: str, rhs_jsonl: str, *, ignore_python_version: bool = False) -> FactDiffReport:
    """Compare two `facts/1` JSONL streams field-by-field with zero tolerance for compensating diffs."""
    lhs_hdr, lhs_files, mismatches = _parse_stream(lhs_jsonl, "lhs")
    rhs_hdr, rhs_files, rhs_errs = _parse_stream(rhs_jsonl, "rhs")
    mismatches.extend(rhs_errs)
    if lhs_hdr["schema"] != FACTS_SCHEMA_VERSION or rhs_hdr["schema"] != FACTS_SCHEMA_VERSION:
        mismatches.append(FactMismatch("header", None, "schema", lhs_hdr["schema"], rhs_hdr["schema"]))
    for scope, keys in (("header", _HEADER_KEYS), ("bundle", _BUNDLE_KEYS)):
        for key in keys:
            if key == "schema" or (key == "python_version" and ignore_python_version):
                continue
            if (key in lhs_hdr) != (key in rhs_hdr) or _cjson(lhs_hdr.get(key)) != _cjson(rhs_hdr.get(key)):
                mismatches.append(FactMismatch(scope, None, key, lhs_hdr.get(key), rhs_hdr.get(key)))
    for path in sorted(lhs_files.keys() | rhs_files.keys(), key=_raw_key):
        lhs_rec, rhs_rec = lhs_files.get(path), rhs_files.get(path)
        if rhs_rec is None or lhs_rec is None:
            mismatches.append(FactMismatch("paths", path, "missing_in_rhs" if rhs_rec is None else "extra_in_rhs", lhs_rec, rhs_rec))
        elif _cjson(lhs_rec) != _cjson(rhs_rec):
            for field in sorted(_FILE_KEYS):
                if _cjson(lhs_rec[field]) != _cjson(rhs_rec[field]):
                    mismatches.append(FactMismatch("file", path, field, lhs_rec[field], rhs_rec[field]))
    if ignore_python_version:
        lhs_jsonl = lhs_jsonl.removeprefix(_cjson(lhs_hdr))
        rhs_jsonl = rhs_jsonl.removeprefix(_cjson(rhs_hdr))
    if not mismatches and lhs_jsonl != rhs_jsonl:
        mismatches.append(FactMismatch("stream", None, "encoding", sha256(lhs_jsonl.encode()).hexdigest(), sha256(rhs_jsonl.encode()).hexdigest()))
    return FactDiffReport(not mismatches, mismatches[0] if mismatches else None, tuple(mismatches), len(lhs_files), len(rhs_files))


def run_facts_cli(argv: Sequence[str] | None = None) -> int:
    """Standalone CLI handler for `goodfence facts --jsonl`."""
    p = argparse.ArgumentParser(prog="goodfence facts", description="Emit or compare canonical facts/1 JSONL.")
    for opt, kw in (("--root", {"default": "."}), ("--jsonl", {"action": "store_true"}), ("--langs", {"default": None}),
                    ("--detector", {"default": DETECTOR_VERSION}), ("--tree", {"default": None}), ("--target", {"default": None}),
                    ("--check", {"action": "store_true"}), ("--lease", {"default": None}), ("--review-dry-run", {"action": "store_true"}),
                    ("--output", {"default": None, "help": "Write output to PATH (refuses symlinks of the checked project)"}),
                    ("--compare", {"default": None}), ("--ignore-python-version", {"action": "store_true"})):
        p.add_argument(opt, **kw)
    args = p.parse_args(list(argv) if argv is not None else None)
    repo, extra = Path(args.root).resolve(), {}
    try:
        if args.lease:
            from goodfence.lease import lease_endpoints
            from goodfence.lease_git import check_lease, open_lease_session
            with open_lease_session(repo, args.lease) as session:
                res, comp = check_lease(session, candidate_tree=args.tree), session.comparison
            extra["touched_set"] = sorted(lease_endpoints(comp.tracked + comp.staged) | comp.untracked) if comp is not None else []
            extra["exit_code"] = 2 if any(i.rule == "goodfence-lease-invalid" for i in res.issues) else (1 if res.issues else 0)
        if args.check:
            from goodfence.policy import evaluate_policy_check
            out = evaluate_policy_check(repo, args.langs, target_ref=args.target, lease_path=args.lease)
            extra["findings"] = list(out.findings)
            extra["exit_code"] = 2 if out.fatal_error is not None else (1 if any(f.severity == "HARD FAIL" for f in out.findings) else 0)
        if args.review_dry_run:
            from goodfence.review.pack import build_evidence_pack
            pack = build_evidence_pack(repo, target_ref=args.target)
            extra["review_dry_run"] = {"digest": pack.digest, "omissions": [dict(o) for o in pack.omitted]}
        stream = dump_facts_jsonl(repo, langs=args.langs, detector=args.detector, tree_oid=args.tree, **extra)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.output:
        try:
            write_in_place(report_path(Path(args.output), Path(args.root)), stream)
        except (OSError, ValueError) as exc:
            print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
            return 2
    elif not args.compare:
        sys.stdout.write(stream)
    if args.compare:
        try:
            report = compare_fact_streams(Path(args.compare).read_bytes().decode("utf-8"), stream, ignore_python_version=args.ignore_python_version)
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if not report.equal:
            print(report.summary(), file=sys.stderr)
            return 2 if any(m.field == "schema" for m in report.mismatches) else 1
    return 0
