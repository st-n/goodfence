"""JavaScript / TypeScript / JSX / TSX language frontend."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict

from goodfence.langs._cfamily import Tok, _JSTS_TYPE_PREFIX, _find_function_body, match_delim, scan_brace_corpus
from goodfence.langs._cfamily_lex import TYPESCRIPT_EXTS
from goodfence.langs._cfamily_expr import (
    delim_ends, js_angle_ends, js_callee_span, js_field_ended, js_in_case_label,
)
from goodfence.langs._cfamily_literals import js_identifier
from goodfence.langs._manifests import (
    LOCAL_UNKNOWN_PATH, UNKNOWN, compact_json, emit, external_candidate, frontend_index, guarded, local_path,
    nearest_config, nearest_package, path_candidate, snapshot_context, snapshot_paths, source_rules,
)
from goodfence.model import FuncInfo, GraphBuilder, LayerInputError, LayerSink, ManifestIndex, PackageGraph, SuppressionHit

JSTS_EXTS: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})
JSX_EXTS: frozenset[str] = frozenset({".jsx", ".tsx", ".js", ".mjs", ".cjs"})
_NODE_NEXT_EXTS = {".js": (".ts", ".tsx"), ".mjs": (".mts",), ".cjs": (".cts",)}
_DECL_EXTS = {".js": ".d.ts", ".mjs": ".d.mts", ".cjs": ".d.cts"}

_DECL_KW = frozenset({"import", "export", "type", "interface", "enum", "class", "namespace", "declare"})
_CTRL_KW = frozenset({"if", "else", "for", "while", "do", "switch", "try", "catch", "const", "let", "var"})
_KEPT_KW = frozenset({
    "if", "else", "for", "of", "in", "while", "do", "switch", "case", "default",
    "return", "break", "continue", "try", "catch", "finally", "throw", "yield",
    "await", "async", "const", "let", "var", "new", "null", "undefined", "true", "false",
    "typeof", "instanceof", "void",
})

_SUPP_RE = re.compile(r"(eslint-disable(?:-next-line|-line)?|@ts-ignore|@ts-expect-error|@ts-nocheck)([^\r\n*]*)")


def _unquote_js_str(raw: str) -> str | None:
    if len(raw) >= 2 and raw[0] in ('"', "'") and raw[-1] == raw[0]:
        return raw[1:-1]
    return None


def _all_brace_specifiers_type_only(inner: list[Tok]) -> bool:
    """Returns True if `{ ... }` import/export specifiers are non-empty and every item starts with `type <ident>`."""
    items: list[list[Tok]] = []
    cur: list[Tok] = []
    for tok in inner:
        if tok.raw == ",":
            if cur:
                items.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        items.append(cur)
    if not items:
        return False
    return all(
        len(it) >= 2 and it[0].kind == "IDENT" and it[0].raw == "type" and (it[1].raw != "as" or len(it) >= 4)
        for it in items
    )


def _extract_jsts_import_specs(code_toks: list[Tok]) -> list[tuple[str, int]]:
    """Token-based, statement-aware JS/TS import/re-export/require extractor.

    Strings and comments are already tokenized by `lex_cfamily`, preventing `"api/*"` from
    swallowing imports and preventing semicolon-free `export type ...\\nimport ...` bleed-through.
    """
    specs: list[tuple[str, int]] = []
    n = len(code_toks)
    i = 0

    while i < n:
        tok = code_toks[i]
        prev_raw = code_toks[i - 1].raw if i > 0 else ""

        if tok.kind == "IDENT" and tok.raw == "import" and prev_raw not in (".", "?."):
            if i + 1 >= n:
                break
            nxt = code_toks[i + 1]
            # Side-effect import: `import "./side"`
            if nxt.kind == "STR":
                spec = _unquote_js_str(nxt.raw)
                if spec:
                    specs.append((spec, tok.line))
                i += 2
                continue

            j = i + 1
            # `import type ... from "..."` (but NOT `import type from "..."` or `import type, { x } from "..."`)
            if (
                code_toks[j].kind == "IDENT"
                and code_toks[j].raw == "type"
                and j + 1 < n
                and code_toks[j + 1].raw not in ("from", ",")
            ):
                # Advance past this type-only import statement up to `from <STR>`
                k = j + 1
                while k < n and code_toks[k].raw not in (";",):
                    if code_toks[k].raw == "{":
                        k = match_delim(code_toks, k) + 1
                        continue
                    if code_toks[k].kind == "IDENT" and code_toks[k].raw == "from" and k + 1 < n and code_toks[k + 1].kind == "STR":
                        k += 2
                        break
                    k += 1
                i = k
                continue

            has_default_or_ns = False
            brace_inner: list[Tok] | None = None
            k = j
            matched_from: int = -1
            while k < n:
                kr = code_toks[k].raw
                if kr == "{":
                    close_b = match_delim(code_toks, k)
                    brace_inner = code_toks[k + 1 : close_b]
                    k = close_b + 1
                    continue
                if code_toks[k].kind == "IDENT" and kr == "from" and k + 1 < n and code_toks[k + 1].kind == "STR":
                    matched_from = k
                    break
                if kr in (";", "=", "}", ")"):
                    break
                if kr in ("*",) or (code_toks[k].kind == "IDENT" and kr not in ("as",)):
                    has_default_or_ns = True
                k += 1

            if matched_from != -1:
                is_type_only = (not has_default_or_ns) and (brace_inner is not None) and _all_brace_specifiers_type_only(brace_inner)
                if not is_type_only:
                    spec = _unquote_js_str(code_toks[matched_from + 1].raw)
                    if spec:
                        specs.append((spec, tok.line))
                i = matched_from + 2
                continue

        elif tok.kind == "IDENT" and tok.raw == "export" and prev_raw not in (".", "?."):
            j = i + 1
            if j < n:
                is_type_kw = code_toks[j].kind == "IDENT" and code_toks[j].raw == "type"
                k = j + 1 if is_type_kw else j
                if k < n and code_toks[k].raw == "*":
                    # `export [type] * [as ns] from "spec"`
                    m = k + 1
                    if m + 1 < n and code_toks[m].kind == "IDENT" and code_toks[m].raw == "as":
                        m += 2
                    if m + 1 < n and code_toks[m].kind == "IDENT" and code_toks[m].raw == "from" and code_toks[m + 1].kind == "STR":
                        if not is_type_kw:
                            spec = _unquote_js_str(code_toks[m + 1].raw)
                            if spec:
                                specs.append((spec, tok.line))
                        i = m + 2
                        continue
                elif k < n and code_toks[k].raw == "{":
                    # `export [type] { ... } from "spec"`
                    close_b = match_delim(code_toks, k)
                    m = close_b + 1
                    if m + 1 < n and code_toks[m].kind == "IDENT" and code_toks[m].raw == "from" and code_toks[m + 1].kind == "STR":
                        inner = code_toks[k + 1 : close_b]
                        if not is_type_kw and not _all_brace_specifiers_type_only(inner):
                            spec = _unquote_js_str(code_toks[m + 1].raw)
                            if spec:
                                specs.append((spec, tok.line))
                        i = m + 2
                        continue

        elif tok.kind == "IDENT" and tok.raw == "require" and prev_raw not in (".", "?."):
            if i + 3 < n and code_toks[i + 1].raw == "(" and code_toks[i + 2].kind == "STR" and code_toks[i + 3].raw == ")":
                spec = _unquote_js_str(code_toks[i + 2].raw)
                if spec:
                    specs.append((spec, tok.line))
                i += 4
                continue

        i += 1

    return specs


def _pkg_of(rel: str) -> str:
    parts = rel.replace("\\", "/").split("/")
    return f"jsts:{parts[0]}" if len(parts) > 1 else "jsts:root"


def _resolve_rel_import(rel: str, spec: str, known: set[str]) -> str | None:
    base_dir = posixpath.dirname(rel)
    joined = posixpath.normpath(posixpath.join(base_dir, spec)) if base_dir else posixpath.normpath(spec)
    if joined in known:
        return joined
    stem, suffix = posixpath.splitext(joined)
    for ext in _NODE_NEXT_EXTS.get(suffix, ()):
        if (cand := stem + ext) in known:
            return cand
    for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"):
        if joined + ext in known:
            return joined + ext
    for idx_name in ("index.ts", "index.tsx", "index.js", "index.jsx"):
        cand = posixpath.join(joined, idx_name)
        if cand in known:
            return cand
    return None


def scan_jsts(
    files: dict[str, str], *, layer_sink: LayerSink | None = None, manifest_index: ManifestIndex | None = None,
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans JS/TS/JSX/TSX source files."""
    layer = _JSLayer(files, layer_sink, manifest_index) if layer_sink is not None else None
    prod_files, toks_by_file, funcs, tok_counts = scan_brace_corpus(
        files,
        lang="jsts",
        lex_kwargs={"template_strings": True, "single_quote_string": True, "js_regex_literals": True},
        jsx_exts=JSX_EXTS,
        layer_scan=layer.extract if layer else None,
        layer_guard=layer.guarded if layer else None,
        extract_kwargs={
            "decl_kw": _DECL_KW,
            "ctrl_kw": _CTRL_KW,
            "kept_kw": _KEPT_KW,
            "fn_kw": frozenset({"function"}),
            "allow_arrow": True,
            "allow_c_style_defs": True,
            "split_on_newline": True,
            "member_ops": frozenset({".", "?."}),
        },
    )
    known = set(prod_files)
    suppressions: list[SuppressionHit] = []
    gb = GraphBuilder("jsts")

    for rel, _src in prod_files.items():
        pkg = _pkg_of(rel)
        gb.add_node(pkg, rel)
        toks = toks_by_file[rel]
        code_toks: list[Tok] = []
        for tok in toks:
            if tok.kind == "COMMENT":
                for m in _SUPP_RE.finditer(tok.raw):
                    line = tok.line + tok.raw.count("\n", 0, m.start())
                    suppressions.append(SuppressionHit(rel, pkg, "jsts", line, m.group(1), m.group(2).strip() or m.group(1)))
            else:
                code_toks.append(tok)

        for spec, line in _extract_jsts_import_specs(code_toks):
            if spec.startswith("."):
                tgt = _resolve_rel_import(rel, spec, known)
                if tgt is not None:
                    gb.add_edge(pkg, rel, tgt, dst_pkg=_pkg_of(tgt), at=(rel, line))
                else:
                    gb.add_unresolved(pkg)
            elif spec.startswith("@/"):
                gb.add_unresolved(pkg)

    macro_counts = {rel: 0 for rel in prod_files}
    return funcs, tok_counts, macro_counts, gb.build(), suppressions


_JS_PACKAGE = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*")
_JS_ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(\n)|([\s\S]))")
_JS_ESCAPE_CHARS = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "0": "\0"}
_JS_BINDINGS = {"module", "require"}


def _js_literal(tok: Tok) -> str | None:
    raw = tok.raw
    if tok.kind != "STR" or len(raw) < 2 or raw[0] != raw[-1] or raw[0] not in "\"'`":
        return None
    inner = raw[1:-1]
    if raw[0] == "`" and re.search(r"(?<!\\)(?:\\\\)*\$\{", inner):
        return None

    def replace(match):
        if number := (match[1] or match[2] or match[3]):
            return chr(int(number, 16))
        return "" if match[4] else _JS_ESCAPE_CHARS.get(match[5], match[5])

    try:
        decoded = _JS_ESCAPE.sub(replace, inner)
        return decoded.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    except (UnicodeError, ValueError):
        return None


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


class _JSLayer:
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
        if not _JS_PACKAGE.fullmatch(name) or any(not part or part in (".", "..") for part in parts[count:]):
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

    def extract(self, path, toks, holes):
        self.sink.note_source("jsts", path)
        directory = posixpath.dirname(path)
        src = self.files[path].removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")

        def record(site, form, literal, operand, provenance, uncertain=False):
            candidates = [UNKNOWN]
            if literal is not None and not uncertain:
                try:
                    candidates = self.resolve(directory, literal, type_only=provenance == "type-only")
                except _JSResolutionCap as exc:
                    self.sink.record_error(LayerInputError("", "jsts", path, str(exc), site.line))
                    return
            if literal is not None and literal.startswith("node:") and not uncertain:
                provenance = "node-builtin"
            emit(self.sink, "jsts", path, site.line, site.start, form, operand, candidates, provenance)

        typescript = posixpath.splitext(path)[1].lower() in TYPESCRIPT_EXTS
        inherited = {}
        for code, template in _js_streams(toks, holes, src):
            ends = delim_ends(code)
            angles = js_angle_ends(code, ends) if typescript else {}
            outer = inherited.get(template, frozenset())
            shadowed, declarations, captures = _js_bindings(code, ends, angles, outer, typescript)
            inherited.update(captures)
            for i, tok in enumerate(code):
                if tok.kind != "IDENT":
                    continue
                raw = js_identifier(tok.raw)
                if raw not in ("import", "export", "require", "module"):
                    continue
                if i in declarations or i and code[i - 1].raw in (".", "?.", "#"):
                    continue
                call = _js_loader_call(code, ends, angles, i, raw, typescript)
                if call is not None:
                    loader, opening = call
                    close = ends[opening]
                    if close < 0:
                        self.sink.record_error(LayerInputError("", "jsts", path, "jsts-loader-syntax", tok.line))
                        continue
                    j = opening + 1
                    stop = close
                    while j < close:
                        if code[j].raw == ",":
                            stop = j
                            break
                        j = max(j, ends[j]) + 1
                    args = code[opening + 1:stop]
                    literal = None
                    if len(args) == 1:
                        arg = args[0]
                        if not arg.raw and arg.kind == "STR":
                            arg = Tok(arg.kind, src[arg.start:arg.end], arg.line, arg.start, arg.end)
                        literal = _js_literal(arg)
                    operand = literal if literal is not None else _js_computed(args, holes, src)
                    record(tok, "js-load", literal, compact_json([loader, operand]), loader, i in shadowed)
                elif raw in ("import", "export"):
                    result = _js_static(code, ends, i, importing=raw == "import")
                    if result is not None:
                        arg, type_only = result
                        literal = _js_literal(arg)
                        record(tok, "js-import" if raw == "import" else "js-export", literal,
                               literal if literal is not None else compact_json([(arg.kind, arg.raw)]),
                               "type-only" if type_only else "value")


def _js_streams(toks, holes, src):
    """Pair each interpolation with the template token in its enclosing stream."""
    yield toks, None
    templates = sorted((tok.start, tok.end) for code in (toks, *holes) for tok in code
                       if tok.kind == "STR" and src.startswith("`", tok.start))
    pending = iter(templates)
    region = next(pending, None)
    nested = []
    for code in holes:
        if not code:
            continue
        start = code[0].start
        while region is not None and region[0] < start:
            while nested and nested[-1][1] <= region[0]:
                nested.pop()
            nested.append(region)
            region = next(pending, None)
        while nested and nested[-1][1] <= start:
            nested.pop()
        yield code, nested[-1][0] if nested else None


def _js_loader_call(toks, ends, angles, i, name, typescript):
    start, opening = i, i + 1
    if name in ("import", "export"):
        return (name, opening) if name == "import" and opening < len(toks) and toks[opening].raw == "(" else None
    if name == "module":
        start, opening = js_callee_span(toks, ends, angles, start, opening, typescript)
        if (opening + 1 >= len(toks) or toks[opening].raw not in (".", "?.")
                or js_identifier(toks[opening + 1].raw) != "require"):
            return None
        name, opening = "module.require", opening + 2
    _, opening = js_callee_span(toks, ends, angles, start, opening, typescript)
    if opening < len(toks) and toks[opening].raw == "?.":
        opening += 1
    opening = angles.get(opening, opening)
    return (name, opening) if opening < len(toks) and toks[opening].raw == "(" else None


def _js_static(toks, ends, i, *, importing):
    j, n = i + 1, len(toks)
    if j >= n:
        return None
    if importing and toks[j].kind == "STR":
        return toks[j], False
    type_only = toks[j].raw == "type" and j + 1 < n and toks[j + 1].raw not in ("from", ",")
    j += type_only
    has_default = importing and j < n and toks[j].kind == "IDENT"
    if has_default:
        j += 1
        if j < n and toks[j].raw == ",":
            j += 1
    if j < n and toks[j].raw == "{" and ends[j] >= 0:
        end = ends[j]
        type_only |= not has_default and _all_brace_specifiers_type_only(toks[j + 1:end])
        j = end + 1
    elif j < n and toks[j].raw == "*":
        j += 3 if j + 2 < n and toks[j + 1].raw == "as" else 1
    elif not importing:
        return None
    if j + 1 < n and toks[j].raw == "from" and toks[j + 1].kind == "STR":
        return toks[j + 1], type_only
    return None


def _js_computed(args, holes, src):
    # The lexer captures interpolation expressions without lexing the file
    # again. Keep literal chunks and code tokens independently.
    def tokens(items):
        result = []
        for tok in items:
            if tok.kind == "STR" and src[tok.start:tok.start + 1] == "`":
                cursor = tok.start
                nested = [hole for hole in holes if hole and tok.start < hole[0].start < hole[-1].end <= tok.end]
                for hole in sorted(nested, key=lambda item: item[0].start):
                    if hole[0].start < cursor:
                        continue
                    boundary = src.rfind("${", cursor, hole[0].start)
                    close = src.find("}", hole[-1].end, tok.end)
                    if boundary < cursor or close < 0:
                        continue
                    result.append(("TEMPLATE", src[cursor:boundary + 2]))
                    result.extend(tokens(hole))
                    cursor = close
                result.append(("TEMPLATE", src[cursor:tok.end]))
            else:
                result.append((tok.kind, tok.raw))
        return result
    return compact_json(tokens(args))


_MEMBER_MODIFIERS = {"abstract", "async", "declare", "get", "override", "private", "protected",
                     "public", "readonly", "set", "static", "*"}


def _js_type_braces(toks, ends, angles, start, types):
    """Mark object types in an annotation or a type alias."""
    i = start
    while i < len(toks):
        if toks[i].raw == "{" and (i == start or toks[i - 1].raw in _JSTS_TYPE_PREFIX):
            types.add(i)
        elif toks[i].raw not in ("&", "|", ".", "?", ":", "=>", "(", "[", "<") and toks[i].kind != "IDENT":
            break
        i = angles.get(i, max(i, ends[i]) + 1)


def _js_member_blocks(toks, ends, angles, typescript):
    """Find class, interface, type-alias and object-literal member lists."""
    blocks, classes, types = set(), set(), set()
    groups = []
    close_to_open = {end: idx for idx, end in enumerate(ends) if end >= 0 and toks[idx].raw in ("(", "[", "{")}
    for i, tok in enumerate(toks[:-1]):
        while groups and ends[groups[-1]] <= i:
            groups.pop()
        if typescript and tok.raw == ":" and i:
            optional = i > 1 and toks[i - 1].raw == "?"
            before = toks[i - 1 - optional]
            group = groups[-1] if groups else -1
            if ((tok.js_role != "expr-colon" or optional) and (
                    before.raw == ")" and before.js_role != "control-close"
                    and (group in blocks or group in types or not js_in_case_label(toks, i - 1, close_to_open))
                    or before.kind == "IDENT" and (group in classes or group in types
                        or group >= 0 and toks[group].raw == "("
                        or i > 1 and toks[i - 2].raw in ("let", "const", "var")))):
                _js_type_braces(toks, ends, angles, i + 1, types)
        if ends[i] >= 0:
            groups.append(i)
        if tok.raw == "{" and tok.js_role == "object":
            blocks.add(i)
        if (tok.raw != "class" and (not typescript or tok.raw not in ("interface", "type"))
                or i and toks[i - 1].raw in (".", "?.", "#")):
            continue
        j = i + 1
        if toks[j].kind != "IDENT" and not (tok.raw == "class" and toks[j].raw == "{"):
            continue
        if tok.raw == "type":
            after = angles.get(j + 1, j + 1)
            if toks[j].line == tok.line and after < len(toks) and toks[after].raw == "=":
                _js_type_braces(toks, ends, angles, after + 1, types)
            continue
        if tok.raw == "interface" and (j + 1 == len(toks) or toks[j + 1].raw not in ("{", "extends", "<")):
            continue
        stops = ("{", ";", "=", ":", ")", "}", "]")
        if tok.raw == "class":
            stops += (",",)
        while j < len(toks) and toks[j].raw not in stops:
            j = angles.get(j, max(j, ends[j]) + 1)
        if j < len(toks) and toks[j].raw == "{":
            if tok.raw == "interface":
                types.add(j)
            else:
                blocks.add(j)
                classes.add(j)
    return blocks, classes, types


def _js_bindings(toks, ends, angles, inherited, typescript):
    """Index possible CommonJS shadows by lexical block and parameter scope."""
    scopes, stack = [0] * len(toks), [0]
    parents = {}
    bindings = defaultdict(set)
    declarations = set()
    member_blocks, class_blocks, type_blocks = _js_member_blocks(toks, ends, angles, typescript)
    initializers, member_group_ends = set(), {}
    functions = {0}
    parameter_ranges = []
    close_to_open = {end: i for i, end in enumerate(ends) if end >= 0 and toks[i].raw == "("}
    annotations = {}
    import_end, import_scope = -1, 0
    for i, tok in enumerate(toks):
        while len(stack) > 1 and ends[stack[-1] - 1] <= i:
            stack.pop()
        scope = scopes[i] = stack[-1]
        prev = toks[i - 1].raw if i else ""
        member = scope - 1 in member_blocks and i >= member_group_ends.get(scope, scope)
        if typescript and tok.raw == "(" and ends[i] >= 0:
            end = ends[i]
            after = end + 1
            if (after < len(toks) and toks[after].raw == ":" and toks[end].js_role != "control-close"
                    and (member or scope - 1 in type_blocks or not js_in_case_label(toks, i, close_to_open))
                    and (member or toks[after].js_role != "expr-colon")):
                region = _find_function_body(toks, ends, after, len(toks), "jsts", False, set())
                if region is not None:
                    annotations[region[0]] = end
                    _js_type_braces(toks, ends, angles, after + 1, type_blocks)
        if member:
            if i in angles:
                member_group_ends[scope] = angles[i]
            elif tok.raw in ("(", "[") and ends[i] >= 0:
                member_group_ends[scope] = ends[i] + 1
            elif tok.raw == "=":
                initializers.add(scope)
            elif tok.raw == ";" or (tok.raw == "," and scope - 1 not in class_blocks):
                initializers.discard(scope)
        if tok.raw == "{" and ends[i] >= 0:
            child = i + 1
            parents[child] = scope
            stack.append(child)
            if scope - 1 in type_blocks:
                type_blocks.add(i)
            if child not in functions and (prev == "=>" or i - 1 in close_to_open or i in annotations):
                end = annotations.get(i, i - (2 if prev == "=>" else 1))
                start = close_to_open.get(end, end - 1) + 1
                callee = toks[start - 2].raw if start > 1 else ""
                if prev == "=>" or toks[end].js_role != "control-close" or callee == "catch":
                    if callee != "catch":
                        functions.add(child)
                    names = _js_binding_names(toks, ends, start, max(start + 1, end))
                    bindings[child].update(names)
                    if names:
                        parameter_ranges.append((start, i, names))
        if tok.raw == "=>" and i + 1 < len(toks) and toks[i + 1].raw != "{":
            start = close_to_open.get(i - 1, i - 2) + 1
            names = _js_binding_names(toks, ends, start, i - int(i - 1 in close_to_open))
            if names:
                end = i + 1
                while end < len(toks) and toks[end].raw not in (",", ";", "}", ")", "]"):
                    end = max(end, ends[end]) + 1
                parameter_ranges.append((start, end, names))
        if tok.raw in ("const", "let", "var") and i + 1 < len(toks) and toks[i + 1].raw in ("{", "["):
            scope = scopes[i]
            if tok.raw == "var":
                while scope not in functions:
                    scope = parents[scope]
            bindings[scope].update(_js_binding_names(toks, ends, i + 1, ends[i + 1] + 1))
        name = js_identifier(tok.raw) if tok.kind == "IDENT" else ""
        if name not in _JS_BINDINGS and name != "import":
            continue
        if name == "import" and prev not in (".", "?.", "#"):
            result = _js_static(toks, ends, i, importing=True)
            if result is not None and not result[1]:
                import_end, import_scope = result[0].start, scope
        nxt = toks[i + 1].raw if i + 1 < len(toks) else ""
        keyword = i - (2 if prev == "*" else 1)
        if (keyword >= 0 and toks[keyword].raw in ("function", "class")
                and not (keyword and toks[keyword - 1].raw in (".", "?.", "#"))):
            declarations.add(i)
            start = keyword - (keyword > 0 and toks[keyword - 1].raw == "async")
            body = ends[i + 1] + 1 if nxt == "(" and ends[i + 1] >= 0 else i + 1
            expression = start and toks[start - 1].raw in ("=", "(", "[", ",", ":", "return", "=>")
            if expression and toks[keyword].raw == "function":
                region = _find_function_body(toks, ends, body, len(toks), "jsts", False, set())
                if region is not None:
                    opening = region[0]
                    functions.add(opening + 1)
                    bindings[opening + 1].add(name)
                    bindings[opening + 1].update(_js_binding_names(toks, ends, i + 2, body - 1))
                    type_blocks.update(j for j in range(body, opening) if toks[j].raw == "{")
                parameter_ranges.append((i + 1, region[0] if region else body, {name}))
            elif expression and body < len(toks) and toks[body].raw == "{":
                bindings[body + 1].add(name)
            else:
                bindings[scope].add(name)
        elif ((opening := angles.get(i + 1, i + 1)) < len(toks) and toks[opening].raw == "("
              and (member or scope - 1 in type_blocks) and ends[opening] >= 0):
            if opening + 1 < ends[opening] and toks[opening + 1].kind in ("STR", "NUM", "REGEX"):
                continue
            first, after = _js_member_start(toks, scope, i), ends[opening] + 1
            if scope - 1 in class_blocks:
                first = _js_decorator_start(toks, scope, first, close_to_open)
            if scope in initializers:
                if not js_field_ended(toks, scope, first):
                    continue
                initializers.discard(scope)
            is_object_literal = scope - 1 in member_blocks and scope - 1 not in class_blocks and scope - 1 not in type_blocks
            if (first == scope or toks[first - 1].raw == "," or not is_object_literal
                    and (toks[first - 1].raw in (";", "}") or toks[first - 1].line < toks[first].line)):
                if after < len(toks) and (
                    toks[after].raw in ("{", ":")
                    or (not is_object_literal and (toks[after].raw in (";", ",", "}")
                                                   or toks[after].line > toks[after - 1].line))
                ):
                    declarations.add(i)
        elif ((prev in ("import", "as") or prev in ("{", ",") and nxt != "as") and tok.start < import_end
              and not (typescript and prev == "as" and i >= 3 and toks[i - 3].raw == "type"
                       and toks[i - 2].kind == "IDENT")):
            bindings[import_scope].add(name)
        elif (prev in ("let", "const", "var") or nxt == "=" and prev not in (".", "?.", "#")
              and not (typescript and prev == "type") and not (
                  member and scope - 1 in class_blocks
                  and (scope not in initializers or js_field_ended(toks, scope, _js_member_start(toks, scope, i)))
              )):
            if prev == "var":
                while scope not in functions:
                    scope = parents[scope]
            bindings[scope].add(name)
        elif name == "module" and [js_identifier(t.raw) for t in toks[i + 1:i + 4]] == [".", "require", "="]:
            bindings[scope].add("module")
    shadowed, captures = set(), {}

    def bound(name, i):
        scope = scopes[i]
        while name not in bindings[scope] and scope:
            scope = parents[scope]
        return (name in bindings[scope] or name in inherited
                or any(lo <= i < hi and name in names for lo, hi, names in parameter_ranges))

    for i, tok in enumerate(toks):
        name = js_identifier(tok.raw) if tok.kind == "IDENT" else ""
        if name in _JS_BINDINGS and bound(name, i):
            shadowed.add(i)
        if tok.kind == "STR" and (not tok.raw or tok.raw.startswith("`")):
            captures[tok.start] = frozenset(name for name in _JS_BINDINGS if bound(name, i))
    return shadowed, declarations, captures


def _js_member_start(toks, scope, i):
    while (i > scope and toks[i - 1].raw in _MEMBER_MODIFIERS and toks[i - 1].line == toks[i].line
           and not (i - 2 >= scope and toks[i - 2].raw in (".", "?.", "#"))):
        i -= 1
    return i


def _js_decorator_start(toks, scope, first, close_to_open):
    line = toks[first].line
    while first > scope and toks[first - 1].line == line:
        name = close_to_open.get(first - 1, first) - 1
        if name < scope or toks[name].kind != "IDENT":
            break
        while name - 2 >= scope and toks[name - 1].raw == ".":
            name -= 2
        if name == scope or toks[name - 1].raw != "@":
            break
        first = name - 1
    return first


def _js_binding_names(toks, ends, lo, hi):
    """Read names at parameter starts and within destructuring patterns."""
    names = set()
    i = lo
    while i < hi:
        raw = js_identifier(toks[i].raw)
        if raw == "...":
            i += 1
            continue
        if raw in ("{", "[") and ends[i] >= 0:
            end = ends[i]
            # Object pattern keys preceding ':' do not bind their own name.
            if raw == "{":
                for j in range(i + 1, end):
                    name = js_identifier(toks[j].raw)
                    if name in _JS_BINDINGS and toks[j + 1].raw in (",", "}", "="):
                        names.add(name)
            else:
                names.update(_js_binding_names(toks, ends, i + 1, end))
            i = end + 1
        else:
            if raw in _JS_BINDINGS:
                names.add(raw)
            i += 1
        while i < hi and toks[i].raw != ",":
            i = max(i, ends[i]) + 1
        i += 1
    return names
