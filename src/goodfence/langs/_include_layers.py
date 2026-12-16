"""Portable shader includes and snapshot-only dependency closure."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import chain
import posixpath

from goodfence.config_values import matches_any_glob, shader_header
from goodfence.engine_config import Search
from goodfence.langs._cpp_scan import _Cursor, _Invalid, scan_cpp_ops
from goodfence.layer_config import MAX_OPERAND_BYTES
from goodfence.layer_match import EngineContext
from goodfence.model import (
    CPP_OP_COMPUTED, CPP_OP_CONDITIONAL, CPP_OP_TRIGRAPH_UNCERTAIN,
    BlobFacts, BlobOpFact, ErrorFact, LayerCandidate, LayerRef, LayerSite, Ops,
)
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
