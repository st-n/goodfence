"""Resolve portable C# dependency sites against snapshot declarations and Unity ownership."""

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
import re
from unicodedata import category

from goodfence.langs._manifests import UNKNOWN, external_candidate, path_candidate
from goodfence.langs._pwsh_lex import PWSH_WS, PwshLimit, Token, lex_pwsh
from goodfence.langs._script_common import ImportEdge, Match, MatchKind
from goodfence.layer_match import EngineContext
from goodfence.model import Facts, LayerRef, LayerSite, UnityIndex
from goodfence.script_config import (
    consume_comma_list,
    eval_literal,
    iter_stmts,
    split_tokens,
    strip_pwsh_ws,
)
from goodfence.source_io import LayerInputReadError

_CONDITIONAL = 0x01
_UNCERTAIN = 0x02
_GLOBAL_USING = 0x04
_ABSOLUTE = 0x08
_EDITOR = 0x80
_BUILTINS = frozenset(("System", "Microsoft", "UnityEngine", "UnityEditor", "NUnit"))
_MANAGED = frozenset(("UnityEditor", "NUnit"))
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))")


def _alias(operand):
    # Only the RHS is decoded by the extractor. The LHS ends before any comment or '='.
    raw = re.split(r"[\s/=]", operand.removeprefix("@"), maxsplit=1)[0]
    name = _ESCAPE.sub(lambda match: chr(int(match[1] or match[2], 16)), raw)
    return "".join(c for c in name if category(c) != "Cf")


class _Symbols:
    """Declarations remain workspace-wide even when global directives are assembly-local."""

    def __init__(self, ctx, facts):
        self.ctx = ctx
        self.namespaces = defaultdict(dict)
        self.types = defaultdict(dict)
        self.externals = _BUILTINS.union(ctx.options.csharp.external_namespaces)
        for path in sorted(facts):
            ctx.charge("state")
            blob = facts[path]
            if blob.errors:
                error = blob.errors[0]
                detail = f"line {error.line_or_none}" if error.line_or_none else ""
                raise LayerInputReadError(path, error.cause, detail, fatal=error.cause.endswith("-cap"))
            for op in blob.declarations:
                ctx.charge("probe")
                _, _, name, flags = op.args
                owners = (self.namespaces if op.tag == "cs-ns" else self.types)[name]
                owners[path] = not flags & _CONDITIONAL or owners.get(path, False)
        self.ordered = sorted(self.namespaces)

    def contributors(self, name):
        # "namespace A.B" also introduces A. Use a range instead of materializing every ancestor.
        if name in self.namespaces:
            yield self.namespaces[name]
        prefix = name + "."
        self.ctx.charge("probe")
        start = bisect_left(self.ordered, prefix)
        for i in range(start, len(self.ordered)):
            self.ctx.charge("probe")
            child = self.ordered[i]
            if not child.startswith(prefix):
                break
            yield self.namespaces[child]

    def lookup(self, form, name, floor):
        """Match at least one written component beyond a namespace or import prefix."""
        key = name
        while len(key) > floor:
            self.ctx.charge("probe")
            found = False
            if form != "cs-import" and key in self.types:
                found = True
                yield key, self.types[key]
            if form != "cs-static":
                for owners in self.contributors(key):
                    found = True
                    yield key, owners
            if found or form != "cs-qualified":
                return
            key = key.rpartition(".")[0]

    def external(self, name, floor):
        while len(name) > floor:
            self.ctx.charge("probe")
            if name in self.externals:
                return name
            name = name.rpartition(".")[0]
        return None


class _Usings:
    """Canonical targets resolved in the declaring scope, independent of consumer spelling."""

    def __init__(self, namespace):
        self.namespace = namespace
        self.aliases = defaultdict(dict)
        self.prefixes = {}

    def bind(self, ctx, op, names):
        bindings = self.prefixes
        if op.tag == "cs-alias":
            ctx.charge("probe")
            bindings = self.aliases[_alias(op.args[2])]
        definite = not op.args[-1] & _CONDITIONAL
        for name in names:
            ctx.charge("probe")
            bindings[name] = definite or bindings.get(name, False)


class _Site:
    def __init__(self, symbols, path, op):
        self.symbols = symbols
        self.ctx = symbols.ctx
        self.path = path
        self.form = op.tag
        self.line, self.offset, self.operand, qualified, context, self.flags = op.args
        self.name = qualified or self.operand
        self.namespace, self.scope, self.shadow = context.split("#")
        self.names = {}
        self.candidates = {}

    def add(self, candidate):
        key = candidate.kind, candidate.target
        if key not in self.candidates:
            if len(self.candidates) >= 256:
                raise LayerInputReadError(self.path, "layer-candidate-cap", fatal=True)
            self.ctx.charge("contribution")
            self.candidates[key] = candidate

    def match(self, name, floor=0):
        """Only an unconditional local binding rules out candidates at outer levels."""
        local = ""
        certain = False
        for local, owners in self.symbols.lookup(self.form, name, floor):
            for path, unconditional in owners.items():
                self.ctx.charge("probe")
                certain |= unconditional
                self.add(path_candidate(path, self.ctx.eligible))

        # Keep managed SDK rules effective even for a colliding declaration or a more specific policy root.
        external = self.symbols.external(name, floor)
        if external and (not certain or len(external) > len(local)):
            self.add(external_candidate("ns:" + external))
        root = name.partition(".")[0]
        if root in _MANAGED and len(root) > floor:
            self.add(external_candidate("ns:" + root))
        if self.form != "cs-qualified" and (local or external):
            self.ctx.charge("probe")
            self.names[name] = None
        return certain

    def visible(self, scopes, assembly):
        # A directive sees enclosing scopes. Peer directives in the same body are outside its scope.
        scope = self.scope
        groups = defaultdict(list)
        while True:
            self.ctx.charge("probe")
            if self.form == "cs-qualified" or scope != self.scope:
                bindings = scopes.get(scope)
                if bindings:
                    groups[bindings.namespace].append(bindings)
                if scope == "0" and assembly:
                    groups[""].append(assembly)
            if scope == "0":
                return groups
            scope = scope.rpartition(".")[0] or "0"

    def search(self, scopes, assembly):
        if self.flags & _UNCERTAIN:
            self.add(UNKNOWN)
            return
        if self.flags & _ABSOLUTE:
            self.match(self.name)
            return

        visible = self.visible(scopes, assembly)
        head, dot, tail = self.name.partition(".")
        namespace = self.namespace
        while True:
            self.ctx.charge("probe")
            groups = visible.get(namespace, ())
            for group in groups:
                definite = False
                for target, certain in group.aliases.get(head, {}).items():
                    self.ctx.charge("probe")
                    self.match(target + dot + tail)
                    definite |= certain
                if definite:
                    return

            direct = namespace + "." + self.name if namespace else self.name
            if self.match(direct, len(namespace)):
                return
            definite = False
            for group in groups:
                for prefix, certain in group.prefixes.items():
                    self.ctx.charge("probe")
                    definite |= self.match(prefix + "." + self.name, len(prefix)) and certain
            if definite or not namespace:
                return
            namespace = namespace.rpartition(".")[0]

    def reference(self, owner):
        if not self.candidates:
            if self.form == "cs-qualified" and not self.flags & _ABSOLUTE:
                return None
            self.add(UNKNOWN)
        site = LayerSite(self.path, self.line, self.offset, self.form, owner)
        candidates = tuple(self.candidates[key] for key in sorted(self.candidates))
        return LayerRef("csharp", self.path, site, self.operand, candidates, editor_guard=bool(self.flags & _EDITOR))


def resolve_csharp(
    ctx: EngineContext, facts: Facts, seeds: frozenset[str], index: UnityIndex | None,
) -> Iterator[LayerRef]:
    """Bind global directives before visiting seed files in deterministic physical order."""
    symbols = _Symbols(ctx, facts)

    def group(path):
        # Manual C# files outside Unity's inventory have no proven shared assembly.
        return index.owners.get(path, (path,)) if index is not None else None

    # Global using directives occur at compilation-unit scope and cannot depend on peer usings.
    # Store their decoded targets here. Expand candidates only when visiting a physical seed site.
    assemblies = {}
    for path in sorted(facts):
        for op in facts[path].layer_ops:
            ctx.charge("probe")
            flags = op.args[-1]
            if flags & _GLOBAL_USING and not flags & _UNCERTAIN:
                key = group(path)
                if key not in assemblies:
                    ctx.charge("state")
                    assemblies[key] = _Usings("")
                assemblies[key].bind(ctx, op, (op.args[3] or op.args[2],))

    for path in sorted(seeds):
        if path not in facts:
            raise LayerInputReadError(path, "missing-csharp-facts")
        owner = index.owners.get(path, "") if index is not None else ""
        assembly = assemblies.get(group(path))
        scopes = {}
        for op in facts[path].layer_ops:
            ctx.charge("probe")
            site = _Site(symbols, path, op)
            if site.form == "cs-qualified" and site.shadow != "0" and not site.flags & _ABSOLUTE:
                continue
            site.search(scopes, assembly)
            if site.form != "cs-qualified" and not site.flags & (_GLOBAL_USING | _UNCERTAIN):
                if site.scope not in scopes:
                    ctx.charge("state")
                    scopes[site.scope] = _Usings(site.namespace)
                scopes[site.scope].bind(ctx, op, site.names or (site.name,))
            ref = site.reference(owner)
            if ref:
                yield ref


_PWSH_EXPLICIT_EXTS = (".psd1", ".psm1", ".ps1")
_PWSH_COMMA_OP = frozenset({","})
_PWSH_MANIFEST_KEYS = {"rootmodule": "import", "moduletoprocess": "import", "nestedmodules": "import", "scriptstoprocess": "dot", "requiredmodules": "import"}
_PWSH_REQ_SWITCH = frozenset({"runasadministrator"})


@dataclass(frozen=True, slots=True)
class _RawEdge:
    line: int
    kind: str
    target_expr: str | None
    raw: str


def _norm_join_path_tokens(k: list[Token]) -> str | None:
    if len(k) == 3 and k[0].v.lower() == "join-path" and k[1].k == "var" and k[1].v == "psscriptroot" and k[2].k in ("str", "word") and not k[2].dyn:
        return "<here>/" + k[2].v.replace("\\", "/")
    return None


def _norm_path_expr(tok: Token | None) -> str | None:
    if tok is None:
        return None
    if tok.k in ("word", "str") and not tok.dyn:
        return tok.v.replace("\\", "/")
    if tok.k in ("word", "str") and tok.names == ["psscriptroot"] and tok.v.startswith("\0") and not tok.subs:
        return "<here>" + tok.v[1:].replace("\\", "/")
    return _norm_join_path_tokens([x for x in (tok.kids or []) if x.k != "nl"]) if tok.k == "grp" and tok.op == "(" else None


def _raw_dynamic(tok: Token | None) -> str:
    return "" if tok is None else ("$" + tok.v if tok.k == "var" else "<dynamic>")


def _hashtable_entries(kids: list[Token]) -> list[tuple[str, int, list[Token]]]:
    entries, i, n = [], 0, len(kids)
    while i < n:
        while i < n and (kids[i].k == "nl" or (kids[i].k == "op" and kids[i].v == ";")):
            i += 1
        if i >= n:
            break
        kt = kids[i]
        if kt.k in ("id", "word", "str") and not kt.dyn:
            j = i + 1
            while j < n and kids[j].k == "nl":
                j += 1
            if j < n and kids[j].k == "op" and kids[j].v == "=":
                j += 1
                while j < n and kids[j].k == "nl":
                    j += 1
                vals: list[Token] = []
                while j < n:
                    t = kids[j]
                    j += 1
                    if t.k == "op" and t.v == ";":
                        break
                    if t.k == "nl":
                        if vals and vals[-1].k == "op" and vals[-1].v == ",":
                            continue
                        break
                    vals.append(t)
                entries.append((kt.v.lower(), kt.line, vals))
                i = j
                continue
        i += 1
    return entries


def _expand_module_tok(tok: Token, depth: int, *, manifest: bool) -> list[tuple[str | None, str, int]]:
    if depth > 16:
        return [(None, "<dynamic>", tok.line)]
    if tok.k == "grp" and tok.op in ("@(", "("):
        if tok.op == "(" and (jp := _norm_path_expr(tok)) is not None:
            return [(jp, jp, tok.line)]
        return [it for stmt in iter_stmts(tok.kids or []) for sub in split_tokens(stmt, _PWSH_COMMA_OP)[0] for it in _expand_module_chunk(sub, depth + 1, manifest=manifest)]
    if tok.k == "grp" and tok.op == "@{":
        for key, _, vals in _hashtable_entries(tok.kids or []):
            if key == "modulename":
                if not vals:
                    return [] if manifest else [(None, "<dynamic>", tok.line)]
                return [it for sub in split_tokens(vals, _PWSH_COMMA_OP)[0] for it in _expand_module_chunk(sub, depth + 1, manifest=manifest)]
        return [(None, "<dynamic>", tok.line)]
    if (expr := _norm_path_expr(tok)) is not None:
        return [] if (manifest and not strip_pwsh_ws(expr)) else [(expr, expr, tok.line)]
    return [(None, _raw_dynamic(tok), tok.line)]


def _expand_module_chunk(chunk: list[Token], depth: int, *, manifest: bool) -> list[tuple[str | None, str, int]]:
    clean = [t for t in chunk if t.k != "nl"]
    if not clean:
        return []
    if len(clean) == 1:
        return _expand_module_tok(clean[0], depth, manifest=manifest)
    if (jp := _norm_join_path_tokens(clean)) is not None:
        return [(jp, jp, clean[0].line)]
    lk, lv = eval_literal(clean)
    if lk == "str" and isinstance(lv, str):
        expr = lv.replace("\\", "/")
        return [] if (manifest and not strip_pwsh_ws(expr)) else [(expr, expr, clean[0].line)]
    return [(None, "<dynamic>", clean[0].line)]


def _collect_comma_items(args: list[Token], start: int) -> list[Token]:
    items, j, n = [], start, len(args)
    while j < n and args[j].k == "op" and args[j].v == ",":
        j += 1
    if j < n and args[j].k != "par":
        items.append(args[j])
        j += 1
        while j < n and args[j].k == "op" and args[j].v == ",":
            while j < n and args[j].k == "op" and args[j].v == ",":
                j += 1
            if j < n and args[j].k != "par":
                items.append(args[j])
                j += 1
            else:
                break
    return items


def _extract_requires_edges(comments: list[tuple[int, str]], tok_lines: set[int]) -> list[_RawEdge]:
    edges: list[_RawEdge] = []
    for cline, ctext in comments:
        if cline in tok_lines or len(ctext) < 10 or ctext[:9].lower() != "#requires" or ctext[9] not in PWSH_WS:
            continue
        try:
            rtoks = lex_pwsh("requires" + ctext[9:]).tokens
        except PwshLimit:
            continue
        rargs, k = rtoks[1:], 0
        while k < len(rargs):
            if rargs[k].k == "par":
                pv = rargs[k].v
                if pv in ("modules", "module"):
                    for it in _collect_comma_items(rargs, k + 1):
                        edges.extend(_RawEdge(cline, "import", expr, raw) for expr, raw, _ in _expand_module_tok(it, 0, manifest=False))
                    k = consume_comma_list(rargs, k + 1)
                else:
                    k = (k + 1) if (rargs[k].op != ":" and pv in _PWSH_REQ_SWITCH) else consume_comma_list(rargs, k + 1)
            else:
                k += 1
    return edges


def _extract_manifest_edges(root: list[Token]) -> list[_RawEdge]:
    edges: list[_RawEdge] = []
    for stmt in iter_stmts(root):
        cur = stmt
        while len(cur) == 1 and cur[0].k == "grp" and cur[0].op == "(":
            cur = [t for t in (cur[0].kids or []) if t.k != "nl"]
        if len(cur) == 1 and cur[0].k == "grp" and cur[0].op == "@{":
            for key, kline, vals in _hashtable_entries(cur[0].kids or []):
                if (kind := _PWSH_MANIFEST_KEYS.get(key)) is not None and vals:
                    edges.extend(_RawEdge(tline or kline, kind, expr, raw) for chunk in split_tokens(vals, _PWSH_COMMA_OP)[0] for expr, raw, tline in _expand_module_chunk(chunk, 0, manifest=True))
    edges.sort(key=lambda e: (e.line, e.kind, e.raw))
    return edges


def _script_dir(path: str) -> str:
    norm = path.replace("\\", "/")
    return norm.rsplit("/", 1)[0] if "/" in norm else ""


def _is_absolute_path(expr: str) -> bool:
    return expr.startswith("/") or (len(expr) >= 2 and ("A" <= expr[0] <= "Z" or "a" <= expr[0] <= "z") and expr[1] == ":")


def _posix_join_norm(root: str, rel: str) -> str | None:
    parts: list[str] = []
    for base in (root, rel):
        for seg in base.split("/") if base else ():
            if seg and seg != ".":
                if seg == "..":
                    if not parts:
                        return None
                    parts.pop()
                else:
                    parts.append(seg)
    return "/".join(parts) if parts else None


def _expand_candidates(clean: str, kind: str) -> list[str]:
    if kind == "dot" or clean.lower().endswith(_PWSH_EXPLICIT_EXTS):
        return [clean]
    base = clean.rsplit("/", 1)[-1]
    return [f"{clean}/{base}.psd1", f"{clean}/{base}.psm1", f"{clean}.psd1", f"{clean}.psm1"]


def _resolve_edge(raw_edge: _RawEdge, script_dir: str, source_roots: tuple[str, ...], lookup: Callable[[str], Match], *, from_manifest: bool = False) -> ImportEdge:
    if raw_edge.target_expr is None or not (expr := strip_pwsh_ws(raw_edge.target_expr)):
        return ImportEdge(raw_edge.line, raw_edge.raw, raw_edge.kind, None, "unresolved")
    if _is_absolute_path(expr):
        return ImportEdge(raw_edge.line, raw_edge.raw, raw_edge.kind, None, "external")
    if expr.startswith("<here>"):
        tail, roots, is_bare = expr[6:].lstrip("/"), [script_dir], False
    else:
        tail = expr
        is_bare = raw_edge.kind in ("import", "using") and "/" not in tail and not tail.startswith(".") and not tail.lower().endswith(_PWSH_EXPLICIT_EXTS)
        roots = [script_dir] if (not is_bare or from_manifest) else []
        for sr in source_roots:
            if (cleaned := sr.replace("\\", "/").strip("/")) not in roots:
                roots.append(cleaned)
    for root in roots:
        if (clean := _posix_join_norm(root, tail)) is None:
            continue
        for cand in _expand_candidates(clean, raw_edge.kind):
            match = lookup(cand)
            if match.kind is MatchKind.ONE and match.path is not None:
                return ImportEdge(raw_edge.line, raw_edge.raw, raw_edge.kind, match.path, "resolved")
            if match.kind is MatchKind.MANY:
                return ImportEdge(raw_edge.line, raw_edge.raw, raw_edge.kind, None, "unresolved")
    return ImportEdge(raw_edge.line, raw_edge.raw, raw_edge.kind, None, "external" if is_bare else "unresolved")
