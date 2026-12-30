"""Portable shader includes and snapshot-only dependency closure."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from hashlib import blake2s
from itertools import chain
import posixpath
import re

from goodfence.config_values import matches_any_glob, shader_header
from goodfence.engine_config import Search
from goodfence.langs._cpp_scan import _Cursor, _Invalid, scan_cpp_ops
from goodfence.langs._script_common import (
    _ASCII_WS, _PARAM_DEF_RE, CLOSERS, OPENERS, FunctionSpan, ImportEdge, Item, LexResult, Mark,
    Match, MatchKind, SimpleCmd, SuppressionHit, _apply_arith_op, _i64, eval_arith_i64,
    parse_signed_arith_int, resolve_static_word,
)
from goodfence.langs._shell_lex import Op, Word
from goodfence.layer_config import MAX_OPERAND_BYTES
from goodfence.layer_match import EngineContext
from goodfence.model import (
    CPP_OP_COMPUTED, CPP_OP_CONDITIONAL, CPP_OP_TRIGRAPH_UNCERTAIN,
    BlobFacts, BlobOpFact, ErrorFact, LayerCandidate, LayerRef, LayerSite, Ops, StatementFact,
)
from goodfence.script_config import ScriptConfig
from goodfence.source_io import LayerInputReadError

_CONDITIONAL = 0x01
_UNCERTAIN = 0x02
_MAX_CANDIDATES = 256
_UNKNOWN = LayerCandidate("unresolved", "", "unresolved", "")


def _hlsl_ops(src: str) -> Ops:
    operations, errors = scan_cpp_ops(src, dialect="hlsl")
    rows = []
    for op in operations:
        flags = _CONDITIONAL if op.flags & CPP_OP_CONDITIONAL else 0
        literal, delimiter = op.literal_or_none, op.delimiter
        if (op.form != "cpp-include" or op.flags & (CPP_OP_COMPUTED | CPP_OP_TRIGRAPH_UNCERTAIN)
                or "??/" in op.operand or "??=" in op.operand):
            flags |= _UNCERTAIN
            literal, delimiter = None, "none"
        elif literal is None or len(op.operand) != len(literal) + 2:
            # A literal include must end after its closing delimiter.
            return (), tuple(rows), (ErrorFact("invalid-operand", op.line), *errors)
        args = op.line, op.offset, op.operand, literal, delimiter, flags
        rows.append(BlobOpFact("hlsl-include", args))
    return (), tuple(rows), errors


def _gd_directives(src: str) -> Iterator[tuple[int, int, str, str]]:
    """Use the physical cursor for splices, comments and quoted spans, including in ignored lines."""
    cur = _Cursor(src, cpp_raw_strings=False)
    start = True
    directive = None
    parts = []
    size = 0
    gap = False
    while True:
        ch = cur.current()
        if not ch or ch == "\n":
            if directive:
                yield line, offset, directive, "".join(parts)
            if not ch:
                return
            cur.i += 1
            cur.line += 1
            start = True
            directive = None
            parts.clear()
            size = 0
            gap = False
            continue
        if ch.isspace():
            cur.i += 1
            gap = bool(parts)
            continue
        position = cur.line, cur.i
        token = cur.token(ch, directive == "include" and not parts)
        if cur.unmatched:
            raise _Invalid("gd-unterminated-string", position[0])
        if token == " ":
            gap = bool(parts)
            continue
        if start and token == "#":
            line, offset = position
            directive = ""
        elif directive == "":
            directive = token
        elif directive in ("include", "ifdef", "ifndef", "if", "else", "elif", "endif"):
            # Only includes need the full operand. Conditions are never evaluated.
            if directive != "include" and len(parts) >= 2:
                continue
            if directive == "include":
                size += len(token.encode()) + gap
                if size > MAX_OPERAND_BYTES:
                    raise _Invalid("layer-operand-cap", line)
            parts.append((" " if gap else "") + token)
            gap = False
        start = False


def _gd_ops(src: str) -> Ops:
    rows = []
    levels = []
    try:
        if not src.isascii():
            src.encode()
        if "\0" in src:
            return (), (), (ErrorFact("nul-byte", None),)
        text = src.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
        for line, offset, name, operand in _gd_directives(text):
            if name == "include":
                flags = _CONDITIONAL if levels else 0
                if not operand or operand.startswith(("<", "'")):
                    raise _Invalid("invalid-operand", line)
                if operand.startswith('"'):
                    if len(operand) <= 2 or operand.find('"', 1) != len(operand) - 1:
                        raise _Invalid("invalid-operand", line)
                    literal, delimiter = operand[1:-1], "quote"
                else:
                    literal, delimiter = None, "none"
                    flags |= _UNCERTAIN
                if len(rows) == 1_000_000:
                    raise _Invalid("gd-site-cap", line)
                args = line, offset, operand, literal, delimiter, flags
                rows.append(BlobOpFact("gd-include", args))
            elif name in ("if", "ifdef", "ifndef"):
                if not operand or name != "if" and not operand.isidentifier():
                    raise _Invalid("gd-invalid-conditional", line)
                if len(levels) == 512:
                    raise _Invalid("gd-conditional-cap", line)
                levels.append((line, False))
            elif name in ("else", "elif", "endif"):
                if not levels or name != "endif" and levels[-1][1]:
                    raise _Invalid("gd-unbalanced-conditional", line)
                if bool(operand) != (name == "elif"):
                    raise _Invalid("gd-invalid-conditional", line)
                if name == "else":
                    levels[-1] = levels[-1][0], True
                elif name == "endif":
                    levels.pop()
        if levels:
            raise _Invalid("gd-unbalanced-conditional", levels[-1][0])
    except UnicodeError:
        return (), (), (ErrorFact("invalid-utf8", None),)
    except _Invalid as exc:
        return (), tuple(rows), (exc.fact,)
    return (), tuple(rows), ()


def include_ops(lang: str, src: str) -> Ops:
    if lang == "hlsl":
        return _hlsl_ops(src)
    if lang == "gdshader":
        return _gd_ops(src)
    raise ValueError(f"unsupported include language {lang!r}")


def _operations(path: str, load: Callable[[str], BlobFacts]) -> tuple[BlobOpFact, ...]:
    facts = load(path)
    if facts.errors:
        error = facts.errors[0]
        detail = f"line {error.line_or_none}" if error.line_or_none else ""
        raise LayerInputReadError(path, error.cause, detail, fatal=error.cause.endswith("-cap"))
    return facts.layer_ops


def _reference(lang, path, op, provenance, candidates):
    line, offset, operand, *_ = op.args
    site = LayerSite(path, line, offset, op.tag, provenance)
    return LayerRef(lang, path, site, operand, candidates)


def _local(path: str) -> LayerCandidate:
    return LayerCandidate("path", path, "path", path)


def _resolve_gd(ctx, seeds, load):
    root = ctx.options.gdshader.project_root
    seen = set()
    queue = deque()

    def discover(path):
        if path not in seen:
            ctx.charge("state")
            seen.add(path)
            queue.append(path)

    for path in sorted(seeds):
        discover(path)
    while queue:
        path = queue.popleft()
        for op in _operations(path, load):
            ctx.charge("contribution")
            literal = op.args[3]
            targets = ()
            if literal is not None:
                try:
                    if literal.startswith("res://"):
                        targets = ctx.lookup(root, literal.removeprefix("res://"), floor=root)
                    else:
                        targets = ctx.lookup(posixpath.dirname(path), literal, floor=root, parents=True)
                except LayerInputReadError as exc:
                    if exc.cause == "unsafe-path":
                        # Preserve the physical operand as unresolved alongside the integrity failure.
                        yield _reference("gdshader", path, op, "", (_UNKNOWN,))
                    raise
            for target in targets:
                discover(target)
            candidates = tuple(map(_local, targets)) or (_UNKNOWN,)
            yield _reference("gdshader", path, op, "", candidates)


@dataclass(slots=True)
class _Site:
    op: BlobOpFact
    targets: set[str] = field(default_factory=set)


@dataclass(slots=True)
class _State:
    path: str
    profile: Search
    directory: str
    # Insertion order also fixes the first error when multiple ancestors are blocked.
    ancestors: dict[str, None] = field(default_factory=dict)
    delta: list[str] = field(default_factory=list)
    children: dict[str, _State] = field(default_factory=dict)
    sites: list[_Site] = field(default_factory=list)
    inherited_quotes: list[_Site] = field(default_factory=list)
    expanded: bool = False
    queued: bool = True


def _directory_lookup(ctx):
    @lru_cache(maxsize=32768)
    def lookup(directory, name, parents):
        hits = ctx.lookup(directory, name, parents=parents, fold=True)
        # Only compare normalized spelling after the snapshot checked every component.
        exact = len(hits) == 1 and hits[0] == posixpath.normpath(posixpath.join(directory, name))
        return hits, exact

    return lookup


class _HlslClosure:
    """One work item per path/profile, with monotone ancestor and site owner sets."""

    def __init__(self, ctx: EngineContext):
        self.ctx = ctx
        self.config = ctx.options.hlsl
        self.lookup = _directory_lookup(ctx)
        self.states: dict[tuple[str, str], _State] = {}
        self.queue: deque[_State] = deque()
        self.candidates: dict[tuple[str, int], set[LayerCandidate]] = {}

    def _discover(self, path: str, profile: Search) -> _State:
        key = path, profile.id
        state = self.states.get(key)
        if state is None:
            self.ctx.charge("state")
            state = _State(path, profile, posixpath.dirname(path) or ".")
            self.states[key] = state
            self.queue.append(state)
        return state

    def _seed(self, seeds):
        flat = Search("FLAT", (), self.config.include_roots)
        for path in sorted(seeds):
            matched = False
            for profile in self.config.search:
                self.ctx.charge("probe", len(profile.from_globs))
                if matches_any_glob(path, profile.from_globs):
                    matched = True
                    self._discover(path, profile)
            if not matched:
                self._discover(path, flat)

    def _propagate(self, child: _State, directories: Iterable[str]) -> None:
        for directory in directories:
            self.ctx.charge("probe")
            if directory in child.ancestors:
                continue
            self.ctx.charge("contribution")
            child.ancestors[directory] = None
            child.delta.append(directory)
            if not child.queued:
                child.queued = True
                self.queue.append(child)

    def _admit(self, state, site, candidate):
        key = state.path, site.op.args[1]
        owners = self.candidates.setdefault(key, set())
        if len(owners) == _MAX_CANDIDATES and candidate not in owners:
            raise LayerInputReadError(state.path, "layer-candidate-cap", fatal=True)
        owners.add(candidate)

    def _probe(self, state, site, directory, name, *, parents=True):
        self.ctx.charge("probe")
        hits, exact = self.lookup(directory, name, parents)
        if len(hits) > 1:
            self.ctx.charge("probe", len(hits))
        for target in hits:
            if target in site.targets:
                continue
            # The initial site charge covers its first candidate, including a final miss.
            if site.targets:
                self.ctx.charge("contribution")
            self._admit(state, site, _local(target))
            site.targets.add(target)
            if target not in state.children:
                child = self._discover(target, state.profile)
                state.children[target] = child
                self._propagate(child, chain(state.ancestors, (state.directory,)))
        return exact

    def _virtual(self, state, site, name):
        if ".." in name.split("/"):
            raise LayerInputReadError(name, "unsafe-path")
        for mount in self.config.mount:
            self.ctx.charge("probe")
            if name == mount.prefix:
                return
            prefix = mount.prefix + "/"
            if name.startswith(prefix):
                self._probe(state, site, mount.root, name[len(prefix):], parents=False)
                return
        if not name.startswith("/"):
            self._probe(state, site, ".", name, parents=False)

    def _expand(self, state: _State, load) -> None:
        state.expanded = True
        for op in _operations(state.path, load):
            self.ctx.charge("contribution")
            site = _Site(op)
            state.sites.append(site)
            name, delimiter = op.args[3:5]
            if name is None:
                continue
            if name.startswith(("/", "Assets/", "Packages/")) or name == "Assets":
                self._virtual(state, site, name)
                continue
            roots = state.profile.include_roots
            if delimiter == "quote":
                if self._probe(state, site, state.directory, name):
                    continue
                state.inherited_quotes.append(site)
                roots = state.profile.quote_roots + roots
            # DXC's root search stays possible even when FXC finds an ancestor.
            for directory in roots:
                if self._probe(state, site, directory, name):
                    break

    def _miss(self, site):
        name = site.op.args[3]
        if name is not None and shader_header(name):
            for selector in self.config.external_includes:
                self.ctx.charge("probe")
                if name == selector or selector.endswith("/**") and name.startswith(selector[:-2]):
                    return LayerCandidate("external", name, "external", name)
        return _UNKNOWN

    def resolve(self, seeds, load):
        self._seed(seeds)
        while self.queue:
            state = self.queue.popleft()
            state.queued = False
            delta, state.delta = state.delta, []
            # New children get the complete set in _probe. Old edges only need additions.
            for child in state.children.values():
                self._propagate(child, delta)
            if not state.expanded:
                self._expand(state, load)
            for site in state.inherited_quotes:
                for directory in delta:
                    self._probe(state, site, directory, site.op.args[3])

        for state in self.states.values():
            for site in state.sites:
                if site.targets:
                    candidates = tuple(map(_local, sorted(site.targets)))
                else:
                    candidate = self._miss(site)
                    self._admit(state, site, candidate)
                    candidates = (candidate,)
                yield _reference("hlsl", state.path, site.op, state.profile.id, candidates)


def resolve_includes(
    lang: str, ctx: EngineContext, seeds: frozenset[str], load: Callable[[str], BlobFacts],
) -> Iterator[LayerRef]:
    ctx.validate_roots((lang,))
    if lang == "gdshader":
        yield from _resolve_gd(ctx, seeds, load)
    elif lang == "hlsl":
        yield from _HlslClosure(ctx).resolve(seeds, load)
    else:
        raise ValueError(f"unsupported include language {lang!r}")


_SHELL_CMD_V_RE = re.compile(r"-[pvV]*[vV][pvV]*")
_SCRIPT_DIR_PARAM_RE = re.compile(r"^\$\{BASH_SOURCE(?:\[0\])?%/\*\}/")
_SCRIPT_DIR_ARG_RAW = frozenset({
    "$0", '"$0"', "${BASH_SOURCE}", '"${BASH_SOURCE}"', "${BASH_SOURCE[0]}",
    '"${BASH_SOURCE[0]}"', "$BASH_SOURCE", '"$BASH_SOURCE"',
})


def _norm_posix(base_dir: str, rel: str) -> str | None:
    parts: list[str] = []
    for seg in (f"{base_dir}/{rel}" if base_dir else rel).split("/"):
        if seg == "..":
            if not parts:
                return None
            parts.pop()
        elif seg and seg != ".":
            parts.append(seg)
    return "/".join(parts) if parts else None


def _script_relative_tail(w: Word, items_by_list: list[list[Item]]) -> str | None:
    if not w.dyn or not w.val.startswith("\0/") or "\0" in w.val[1:]:
        return None
    raw = w.raw[1:-1] if len(w.raw) >= 2 and w.raw[0] == '"' and w.raw[-1] == '"' else w.raw
    if _SCRIPT_DIR_PARAM_RE.match(raw) is not None:
        return w.val[2:]
    if len(w.subs) == 1 and w.subs[0] < len(items_by_list):
        cmds = [it for it in items_by_list[w.subs[0]] if isinstance(it, SimpleCmd)]
        if len(cmds) == 1 and not cmds[0].assigns and cmds[0].words and not cmds[0].words[0].dyn and cmds[0].words[0].val == "dirname":
            cw = cmds[0].words
            idx = 2 if (len(cw) > 1 and not cw[1].dyn and cw[1].val == "--") else 1
            if idx + 1 == len(cw) and cw[idx].raw in _SCRIPT_DIR_ARG_RAW:
                return w.val[2:]
    return None


def _resolve_static_source(rel: str, script_dir: str, source_roots: tuple[str, ...], lookup: Callable[[str], Match]) -> tuple[str, str | None]:
    checked: set[str] = set()
    if (first := _norm_posix(script_dir, rel)) is not None:
        checked.add(first)
        if (m := lookup(first)).kind != MatchKind.NONE:
            return ("resolved", m.path) if (m.kind == MatchKind.ONE and m.path is not None) else ("unresolved", None)
    matches: set[str] = set()
    for root in source_roots:
        clean = root.replace("\\", "/").strip("/")
        if (cand := _norm_posix("" if clean == "." else clean, rel)) is None or cand in checked:
            continue
        checked.add(cand)
        if (m := lookup(cand)).kind == MatchKind.MANY:
            return "unresolved", None
        if m.kind == MatchKind.ONE and m.path is not None:
            matches.add(m.path)
    return ("resolved", next(iter(matches))) if len(matches) == 1 else ("unresolved", None)


def extract_shell_edges(items_by_list: list[list[Item]], path: str, config: ScriptConfig, lookup: Callable[[str], Match]) -> tuple[ImportEdge, ...]:
    script_dir = path.replace("\\", "/").rsplit("/", 1)[0] if "/" in path.replace("\\", "/") else ""
    edges: list[ImportEdge] = []
    for items in items_by_list:
        for it in items:
            if not isinstance(it, SimpleCmd) or not it.words:
                continue
            words, idx = it.words, 0
            while idx < len(words) and not words[idx].dyn and words[idx].val in ("builtin", "command"):
                if words[idx].val == "command" and idx + 1 < len(words) and not words[idx + 1].dyn and _SHELL_CMD_V_RE.fullmatch(words[idx + 1].val):
                    idx = len(words)
                    break
                idx += 2 if (words[idx].val == "command" and idx + 1 < len(words) and not words[idx + 1].dyn and words[idx + 1].val == "--") else 1
            if idx >= len(words) or words[idx].dyn or words[idx].val not in ("source", "."):
                continue
            arg_idx = idx + (2 if idx + 1 < len(words) and not words[idx + 1].dyn and words[idx + 1].val == "--" else 1)
            if arg_idx >= len(words):
                continue
            op = words[arg_idx]
            if (tail := _script_relative_tail(op, items_by_list)) is not None:
                m = lookup(cand) if (cand := _norm_posix(script_dir, tail)) is not None else Match.NONE
                status, target = ("resolved", m.path) if (m.kind == MatchKind.ONE and m.path is not None) else ("unresolved", None)
            elif op.dyn or not op.val:
                status, target = "unresolved", None
            elif op.val.startswith("/"):
                status, target = "external", None
            else:
                status, target = _resolve_static_source(op.val, script_dir, config.source_roots, lookup)
            edges.append(ImportEdge(it.line, op.raw, "source", target, status))
    return tuple(sorted(edges, key=lambda e: (e.line, e.raw, e.kind, e.status, e.target or "")))


def _norm_clone_stmt(cmd: SimpleCmd) -> tuple[str, ...]:
    if not cmd.words:
        return ("=",) * len(cmd.assigns)
    return tuple((x.val if not x.dyn else "$") if i == 0 else (x.val.split("=", 1)[0] if (x.val.startswith("-") and not x.dyn) else ("$" if x.dyn else "S")) for i, x in enumerate(cmd.words))


def extract_shell_functions(items_by_list: list[list[Item]]) -> tuple[FunctionSpan, ...]:
    spans: list[FunctionSpan] = []
    for items in items_by_list:
        st: list[tuple[tuple[str, int] | None, list[StatementFact], int]] = []
        for it in items:
            if isinstance(it, Mark):
                if it.mark in OPENERS:
                    st.append((it.fn, [], it.line))
                elif it.mark in CLOSERS and st:
                    fn, stmts, _ = st.pop()
                    if fn is not None:
                        spans.append(FunctionSpan(fn[0], fn[1], it.line, sum(s.token_count for s in stmts), tuple(stmts)))
                    elif st:
                        st[-1][1].extend(stmts)
            elif st and len(norm := _norm_clone_stmt(it)) >= 2:
                st[-1][1].append(StatementFact(blake2s(" ".join(norm).encode("utf-8"), digest_size=8).digest(), len(norm), norm))
    return tuple(sorted(spans, key=lambda f: (f.line, f.end_line, f.name)))


def count_shell_tokens(lex_res: LexResult) -> int:
    return sum(1 for toks in lex_res.lists for tok in toks if not (isinstance(tok, Op) and tok.raw in ("\n", "pat(", "pat)")))


_SC_KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
_SC_CODE_RE = re.compile(r"(?:SC)?([0-9]{4})$")
_SC_RANGE_RE = re.compile(r"(?:SC)?([0-9]{4})-(?:SC)?([0-9]{4})$")


def _parse_shellcheck(text: str) -> list[str]:
    if not text.startswith("#") or text.startswith("##"):
        return []
    rest = text[1:].lstrip(" \t")
    if not rest.startswith("shellcheck") or len(rest) <= 10 or rest[10] not in " \t":
        return []
    i, n, codes = 10, len(rest), []
    while i < n:
        while i < n and rest[i] in " \t":
            i += 1
        if i >= n or rest[i] == "#":
            break
        m = _SC_KEY_RE.match(rest, i)
        if m is None or m.end() + 1 >= n or rest[m.end()] != "=":
            return []
        key, i = m.group(0), m.end() + 1
        if rest[i] in ('"', "'"):
            end = rest.find(rest[i], i + 1)
            if end < 0 or (end + 1 < n and rest[end + 1] not in " \t"):
                return []
            val, i = rest[i + 1 : end], end + 1
        else:
            j = i
            while j < n and rest[j] not in " \t":
                j += 1
            val, i = rest[i:j], j
        if key == "disable":
            if not val:
                return []
            for item in val.split(","):
                parsed = "all" if item == "all" else ("SC" + mc.group(1) if (mc := _SC_CODE_RE.match(item)) else (f"SC{mr.group(1)}-SC{mr.group(2)}" if (mr := _SC_RANGE_RE.match(item)) else None))
                if parsed is None:
                    return []
                codes.append(parsed)
    return codes


def extract_shell_suppressions(lex_res: LexResult) -> tuple[SuppressionHit, ...]:
    fc = min((tok.line for toks in lex_res.lists[: lex_res.top_count] for tok in toks if not (isinstance(tok, Op) and tok.raw == "\n")), default=None)
    return tuple(sorted(
        (SuppressionHit(ln, "shellcheck-file" if (fc is None or ln < fc) else "shellcheck", c, "") for ln, t, own in lex_res.comments if own for c in _parse_shellcheck(t)),
        key=lambda h: (h.line, h.kind, h.lint, h.target),
    ))


_ARITH_INC_RE = re.compile(r"^(?:([A-Za-z_][A-Za-z0-9_]*)\s*(\+\+|--)|(\+\+|--)\s*([A-Za-z_][A-Za-z0-9_]*))$")
_ARITH_ASS_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(\+=|-=|\*=|/=|%=|<<=|>>=|&=|\^=|\|=|=(?!=))\s*(.+)$", re.S)
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_TRAP_DQ_RE = re.compile(r'\\(.)|\$\(\(([^)]*)\)\)|\$\{([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)|([$`])')


def apply_arith_mut(expr: str, env: dict[str, str | None]) -> None:
    clauses, dep, st = [], 0, 0
    for idx, ch in enumerate(expr):
        dep += (ch == "(") - (ch == ")" and dep > 0)
        if ch == "," and dep == 0:
            clauses.append(expr[st:idx])
            st = idx + 1
    for cl in (c.strip(_ASCII_WS) for c in (*clauses, expr[st:])):
        if not cl:
            continue
        if (m := _ARITH_INC_RE.match(cl)) is not None:
            nm, op = (m.group(1) or m.group(4)), (m.group(2) or m.group(3))
            v = parse_signed_arith_int(env[nm]) if env.get(nm) is not None else None
            env[nm] = str(_i64(v + (1 if op == "++" else -1))) if v is not None else None
        elif (m := _ARITH_ASS_RE.match(cl)) is not None:
            nm, op, rhs = m.groups()
            rv = eval_arith_i64(rhs, env)
            lv = None if op == "=" else (parse_signed_arith_int(env[nm]) if env.get(nm) is not None else None)
            res = rv if op == "=" else (_apply_arith_op(op[:-1], lv, rv) if (lv is not None and rv is not None) else None)
            env[nm] = str(res) if res is not None else None
        elif "++" in cl or "--" in cl or any(cl[i] == "=" and (i == 0 or cl[i - 1] not in "=!<>") and (i + 1 >= len(cl) or cl[i + 1] != "=") for i in range(len(cl))):
            for nm in _IDENT_RE.findall(cl):
                env[nm] = None


def resolve_trap_word(word: Word, env: dict[str, str | None]) -> str | None:
    if (direct := resolve_static_word(word, env)) is not None:
        return direct
    if word.subs or len(word.raw) < 2 or word.raw[0] != '"' or word.raw[-1] != '"':
        return None
    ok = True

    def repl(m: re.Match[str]) -> str:
        nonlocal ok
        esc, ar, br, vn, bad = m.groups()
        if not ok or bad is not None:
            ok = False
            return ""
        if esc is not None:
            return esc if esc in '"\\$`' else "\\" + esc
        val: str | None = None
        if ar is not None:
            val = str(ev) if (ev := eval_arith_i64(ar, env)) is not None else None
        elif vn is not None:
            val = env.get(vn)
        elif br is not None and _IDENT_RE.fullmatch(br):
            val = env.get(br)
        elif br is not None and (pm := _PARAM_DEF_RE.match("${" + br + "}")) is not None:
            pvn, op, df = pm.groups()
            val = df if pvn not in env else (None if env[pvn] is None else (df if (env[pvn] == "" and op.startswith(":")) else env[pvn]))
        if val is None:
            ok = False
            return ""
        return val

    out = _TRAP_DQ_RE.sub(repl, word.raw[1:-1])
    return out if ok else None


def join_envs(envs: list[dict[str, str | None]]) -> dict[str, str | None]:
    return {k: (vals[0] if (vals[0] is not None and all(v == vals[0] for v in vals)) else None) for k in {k for e in envs for k in e} for vals in ([e.get(k) for e in envs],)} if envs else {}
