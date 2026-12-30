"""Resolve C++ operations against one snapshot. No host include path or basename fallback."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from hashlib import sha256
from heapq import merge
import posixpath
import re

from goodfence.blob_facts import RawBlobs, active_blob_cache, classify_decode_profile
from goodfence.config_values import CPP_LAYER_ONLY, CppLayerConfig, matches_any_glob
from goodfence.langs.cpp import CPP_EXTS, cpp_facts
from goodfence.layer_config import STANDARD_HEADERS, is_external_name
from goodfence.model import (
    CPP_OP_COMPUTED, CPP_OP_TRIGRAPH_UNCERTAIN, BlobFacts, CppLayerOp, LayerCandidate,
    LayerInputError, LayerRef, LayerRule, LayerSink, LayerSite,
)
from goodfence.source_io import LayerInputReadError, snapshot_dirs

CPP_SEEDS = CPP_EXTS | CPP_LAYER_ONLY
_TUS = frozenset(".c .cc .cpp .cxx .c++ .cppm .ixx .ccm .cxxm .mpp .mxx".split())
_HEADERS = CPP_SEEDS - _TUS
_MAX_STATES = 250_000
_MAX_CONTRIBUTIONS = 1_000_000
_MAX_PROBES = 20_000_000
_MAX_CANDIDATES = 256
_UNKNOWN = (LayerCandidate("unresolved", "", "unresolved", ""),)
_LOOKUP = {"cpp-include", "cpp-import", "cpp-header-unit"}
assert len(STANDARD_HEADERS) == 195
assert sha256("".join(name + "\n" for name in sorted(STANDARD_HEADERS)).encode("ascii")).hexdigest() == (
    "0661ba7253aa46306cc9f189b72de36d08a1a8b8d3916a16b8c417eca5a07541"
)


def _suffix(path):
    return posixpath.splitext(path)[1].lower()


def _root(root):
    return "" if root == "." else root


def _under(path, root):
    return not root or path.startswith(root + "/")


class _OwnerEvidence(str):
    """A printable provenance with a bounded preview for cross-context aggregation."""

    __slots__ = ("examples", "example_count")


def _examples(items):
    if len(items) == 1:
        return items[0]
    preview = tuple(items[:8])
    omitted = f" ({len(items) - 8} omitted)" if len(items) > 8 else ""
    text = _OwnerEvidence(", ".join(preview) + omitted)
    text.examples = preview
    text.example_count = len(items)
    return text


class _Selectors:
    """Partition fields without changing the order of IDs or tests within a field."""

    def __init__(self, fields):
        self.exact = defaultdict(list)
        self.prefix = defaultdict(list)
        self.general = []
        for key, patterns in sorted(fields):
            for pattern in sorted(patterns):
                first = pattern.partition("/")[0]
                if not ("*" in pattern or "?" in pattern):
                    bucket = self.exact[pattern]
                elif "/" in pattern and "*" not in first and "?" not in first:
                    bucket = self.prefix[first]
                else:
                    bucket = self.general
                bucket.append((key, pattern))

    def matching(self, path, charge, remaining=None):
        buckets = [self.general]
        for index, name in ((self.exact, path), (self.prefix, path.partition("/")[0])):
            if index:
                charge(path)
                buckets.append(index.get(name, ()))
        matched = None
        for key, pattern in merge(*buckets):
            if key != matched and (remaining is None or key in remaining):
                charge(path)
                if matches_any_glob(path, (pattern,)):
                    matched = key
                    yield key


class _Probes:
    def __init__(self, sink):
        self.sink = sink
        self.remaining = _MAX_PROBES
        self.fields = {}

    def error(self, path, cause, line=None):
        self.sink.record_error(LayerInputError("", "cpp", path, cause, line))
        if cause.endswith("-cap"):
            raise LayerInputReadError(path, cause, fatal=True)

    def charge(self, path):
        if not self.remaining:
            self.error(path, "cpp-probe-cap")
        self.remaining -= 1

    def matches(self, path, selectors):
        if not selectors:
            return False
        if selectors not in self.fields:
            self.fields[selectors] = _Selectors([(True, selectors)])
        return any(self.fields[selectors].matching(path, self.charge))

    def source_plan(self, rules):
        by_id = {rule.id: rule for rule in rules}
        selectors = _Selectors((key, r.from_globs) for key, r in by_id.items())

        def applicable(path):
            for key in selectors.matching(path, self.charge):
                rule = by_id[key]
                if not self.matches(path, rule.except_from):
                    yield rule
        return applicable

    def unmatched(self, selectors, listing):
        missing = set(selectors)
        if missing:
            plan = _Selectors((pattern, (pattern,)) for pattern in missing)
            for path in sorted(listing):
                missing.difference_update(plan.matching(path, self.charge, missing))
                if not missing:
                    break
        return missing


class _Index:
    def __init__(self, paths, eligible, blocked, cfg, sink):
        self.sink = sink
        self.probes = _Probes(sink)
        self.charge = self.probes.charge
        self.error = self.probes.error
        self.paths = frozenset(paths)
        self.blocked = blocked
        self.cfg = cfg
        self.profiles = {profile.id: profile for profile in sorted(cfg.search, key=lambda p: p.id)}
        self.chains = {"FLAT": tuple(map(_root, cfg.include_roots))}
        for key, p in self.profiles.items():
            self.chains[key] = tuple(map(_root, p.quote_roots + p.include_roots + p.system_roots))
        self.roots = tuple(dict.fromkeys(r for chain in self.chains.values() for r in chain))
        self.nodes = {}
        self.eligible = defaultdict(list)
        self.tracked = defaultdict(list)
        self.shadows = defaultdict(list)
        self.noted = set()
        self.dirs = snapshot_dirs(self._index_paths(eligible), self.charge)
        for root in self.roots:
            if root not in self.dirs:
                ancestor = root
                while ancestor and ancestor not in blocked:
                    ancestor = posixpath.dirname(ancestor)
                self.error(ancestor or root, blocked.get(ancestor, "cpp-missing-root"))

    def _index_paths(self, eligible):
        # Interleave directory and suffix indexing to preserve flat probe ordering.
        takeover = self.cfg.generated_headers or self.cfg.uht_generated_headers
        for path in sorted(self.paths.union(self.blocked) if takeover else self.paths):
            if path in self.paths:
                yield path
            if path not in eligible and not takeover:
                continue
            node = 0
            parts = path.split("/")
            for part in reversed(parts):
                self.charge(path)
                node = self.nodes.setdefault((node, part), len(self.nodes) + 1)
                if path in eligible:
                    self.eligible[node].append(path)
                if takeover:
                    self.tracked[node].append(path)
            if path in eligible and not self.profiles:
                for size in (1, 2):
                    if len(parts) >= size and (name := "/".join(parts[-size:])) in STANDARD_HEADERS:
                        self.shadows[name].append(path)

    def join(self, base, parts):
        if self.profiles:
            self.charge(base)
        current = base
        for i, part in enumerate(parts):
            self.charge(base)
            if part == "..":
                if not current:
                    return None
                current = posixpath.dirname(current)
            elif part not in ("", "."):
                current = current + "/" + part if current else part
                if part == ".git" or current == ".goodfence":
                    self.error(current, "unsafe-path")
                    return None
                if current in self.blocked:
                    self.error(current, self.blocked[current])
                    return None
                if i + 1 < len(parts) and current not in self.dirs:
                    return None
        return current if current in self.paths else None

    def _visible(self, path, witness, consumed):
        if self.profiles:
            self.charge(path)
        if consumed:
            parent = posixpath.dirname(witness)
            if path == witness or "" in consumed:
                return False
            while parent:
                self.charge(path)
                if parent in consumed:
                    return False
                parent = posixpath.dirname(parent)
        return True

    def _witnesses(self, path, parts, consumed, *, tracked=False):
        node = 0
        for part in reversed(parts):
            self.charge(path)
            node = self.nodes.get((node, part))
            if node is None:
                return
        index = self.tracked if tracked else self.eligible
        for witness in index.get(node, ()):
            if tracked and not self.profiles:
                self.charge(path)
            if self._visible(path, witness, consumed):
                if witness in self.blocked:
                    self.error(witness, self.blocked[witness])
                yield witness

    def _standard(self, path, name, parts, consumed):
        if not self.profiles and name in self.noted:
            return
        witnesses = (list(self._witnesses(path, parts, consumed)) if self.profiles
                     else self.shadows.get(name, ()))
        if not witnesses:
            return
        examples = (_examples(list(map(ascii, witnesses))) if self.profiles
                    else ", ".join(map(ascii, witnesses)))
        marker = (name, examples) if self.profiles else name
        if marker not in self.noted:
            self.noted.add(marker)
            if note := getattr(self.sink, "note_notice", None):
                note(f"cpp-std-shadow {name!r} also appears at {examples}. "
                     "Add the missing include root to layers.cpp.include_roots for local ownership.")

    def _miss(self, path, op, name, parts, consumed):
        if not is_external_name("cpp", name):
            return _UNKNOWN, "noncanonical header miss"
        matches = self.probes.matches if self.profiles else matches_any_glob
        if matches(name, self.cfg.internal_headers):
            return _UNKNOWN, "missing internal header"
        uht = self.cfg.uht_generated_headers and len(parts) == 1 and name.endswith(".generated.h")
        stem = name.removesuffix(".generated.h")
        claim = self.probes.matches(name, self.cfg.generated_headers)
        convention = (uht and op.form == "cpp-include" and op.delimiter == "quote"
                      and op.operand == f'"{name}"' and is_external_name("cpp", stem)
                      and posixpath.basename(path) == stem + ".h")
        if claim or convention:
            if witness := next(self._witnesses(path, parts, (), tracked=True), None):
                return _UNKNOWN, f"tracked takeover {ascii(witness)}"
        if self.profiles:
            for root in self.roots:
                owner = self.join(root, parts)
                if owner and self._visible(path, owner, consumed):
                    return _UNKNOWN, f"cpp-root-evidence possible local owner {ascii(owner)}"
        external = (LayerCandidate("external", name, "external", name),)
        if claim or convention:
            return external, "explicit-generated header" if claim else "UHT generated header"
        if uht:
            return _UNKNOWN, "invalid UHT generated header use"
        if matches(name, self.cfg.external_headers):
            return external, "declared external header"
        if name in STANDARD_HEADERS:
            self._standard(path, name, parts, consumed)
            return external, "standard header"
        if len(parts) >= 2 or self.profiles and _suffix(name) in _HEADERS:
            if witness := next(self._witnesses(path, parts, consumed), None):
                return _UNKNOWN, (f"suffix evidence {ascii(witness)}. Add the missing include root "
                                  "to layers.cpp.include_roots or declare layers.cpp.external_headers")
        if op.delimiter == "quote":
            return _UNKNOWN, "quoted header miss"
        return external, "angle header miss"

    def resolve(self, path: str, op: CppLayerOp) -> tuple[tuple[LayerCandidate, ...], str]:
        """Flat lookup for the standalone oracle."""
        return self.lookup(path, op, "FLAT", None)[:2]

    def lookup(self, path, op, key, slot):
        name = op.literal_or_none
        successor = op.form == "cpp-include-next"
        if successor and slot is None:
            reason = "unknown include_next origin" if self.profiles else "unsupported or computed dependency"
            return _UNKNOWN, reason, None
        if (not successor and op.form not in _LOOKUP or name is None
                or op.flags & (CPP_OP_COMPUTED | CPP_OP_TRIGRAPH_UNCERTAIN)):
            reason = "unsupported or computed dependency"
            if self.profiles:
                reason += ". Review literal include boundaries"
            return _UNKNOWN, reason, None
        if name.startswith("/") or "\\" in name or re.match("[a-zA-Z]:", name):
            return _UNKNOWN, "unsupported header spelling", None
        parts = name.split("/")
        quoted = op.delimiter == "quote"
        chain = self.chains[key]
        directory = posixpath.dirname(path)
        consumed = ()
        if key == "FLAT":
            hits = {}
            for base in dict.fromkeys((directory, *chain) if quoted else chain):
                if owner := self.join(base, parts):
                    if owner not in hits and len(hits) == _MAX_CANDIDATES:
                        self.error(path, "cpp-site-cap" if self.profiles else "layer-candidate-cap", op.line)
                    hits[owner] = LayerCandidate("path", owner, "path", owner)
            if hits:
                evidence = "primary owner " + ascii(next(iter(hits)))
                if self.profiles:
                    evidence = _examples([f"owner {ascii(hit)}" for hit in hits])
                return tuple(hits.values()), evidence, None
        else:
            start = 0 if quoted else len(self.profiles[key].quote_roots)
            if successor:
                start = slot + 1
            winner = None
            examples = []
            if quoted and not successor and (owner := self.join(directory, parts)):
                winner = owner, slot
                examples.append(f"local owner {ascii(owner)}")
            for i in range(start, len(chain)):
                if owner := self.join(chain[i], parts):
                    if winner is None:
                        winner = owner, i
                        examples.append(f"slot {i} owner {ascii(owner)}")
                    else:
                        self.charge(path)
                        examples.append(f"slot {i} shadow {ascii(owner)}")
            if winner is not None:
                owner, supplied = winner
                return (LayerCandidate("path", owner, "path", owner),), _examples(examples), supplied
            if successor:
                consumed = frozenset(chain[:start])
        return (*self._miss(path, op, name, parts, consumed), None)


def _read_facts(path, raw_blobs, reads):
    blob = raw_blobs.get(path)
    if blob is not None:
        return cpp_facts(path, blob[0], blob)
    item = next(reads, None)
    if item is None or item[0] != path or item[1] is None:
        return None
    source = item[1]
    if isinstance(source, bytes) and active_blob_cache() is not None:
        try:
            text = source.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
        except UnicodeError:
            return cpp_facts(path, source, None)
        profile = classify_decode_profile(source, text, mode="layer-strict", codec="utf-8-sig")
        blob = source, profile
    return cpp_facts(path, source, blob)


def _state_order(state):
    path, key, slot = state
    return path, key, -1 if slot is None else slot


class _Traversal:
    def __init__(self, index, rules, read, raw_blobs, extracted):
        self.index = index
        self.rules = sorted((r for r in rules if "cpp" in r.langs), key=lambda r: r.id)
        self.read = read
        self.raw_blobs = raw_blobs
        self.extracted = extracted
        self.facts = {}
        self.failures = []
        self.bridges = set()
        self.seen = set()
        self.pending = []
        self.remaining = _MAX_CONTRIBUTIONS
        self.candidates = {}
        self.matches = index.probes.matches if index.profiles else matches_any_glob
        self.sources = index.probes.source_plan(self.rules) if index.profiles else None

    def selected(self, path, rule):
        return self.matches(path, rule.from_globs) and not self.matches(path, rule.except_from)

    def enqueue(self, path, key, slot):
        if self.index.profiles:
            self.index.charge(path)
        state = path, key, slot
        if state not in self.seen:
            if self.index.profiles and len(self.seen) == _MAX_STATES:
                self.index.error(path, "cpp-context-cap")
            self.seen.add(state)
            self.pending.append(state)

    def run(self, eligible, *, profiles_only=False):
        profiles = self.index.profiles
        selectors = _Selectors((key, p.from_globs) for key, p in profiles.items())
        unmatched = []
        for path in sorted(self.index.paths):
            if _suffix(path) not in CPP_SEEDS:
                continue
            if path not in eligible:
                selected = self.sources(path) if self.sources else (self.selected(path, r) for r in self.rules)
                if not any(selected):
                    continue
            matched = False
            for key in selectors.matching(path, self.index.charge):
                matched = True
                root = profiles[key].entry_root
                slot = None
                if root and _under(path, _root(root)):
                    slot = self.index.chains[key].index(_root(root))
                self.enqueue(path, key, slot)
            if not matched:
                unmatched.append(path)
        self.drain()
        reached = frozenset(self.facts)
        if not profiles_only:
            for path in unmatched:
                if path not in reached or _suffix(path) in _TUS:
                    self.enqueue(path, "FLAT", None)
            self.drain()
        # A later transition can make an earlier broken seed a required bridge.
        if profiles:
            self.failures.sort(key=lambda failure: failure[0])
        for path, cause, line in self.failures:
            if profiles_only:
                self.index.error(path, cause, line)
            for rule in self.rules:
                if path in self.bridges or self.selected(path, rule) or self.matches(path, rule.to_globs):
                    self.index.sink.record_error(LayerInputError(rule.id, "cpp", path, cause, line))
        return reached

    def drain(self):
        while self.pending:
            batch = sorted(self.pending, key=_state_order)
            self.pending.clear()
            missing = list(dict.fromkeys(
                p for p, _, _ in batch if p not in self.facts and p not in self.extracted and p not in self.raw_blobs
            ))
            reads = iter(self.read(missing)) if missing else iter(())
            for path, key, slot in batch:
                if path not in self.facts:
                    self.index.sink.note_source("cpp", path)
                    facts = (self.extracted[path] if path in self.extracted
                             else _read_facts(path, self.raw_blobs, reads))
                    self.facts[path] = facts
                    if facts is None:
                        self.failures.append((path, "missing-input", None))
                        continue
                    for error in facts.errors:
                        if error.cause.endswith("-cap"):
                            self.index.error(path, error.cause, error.line_or_none)
                        self.failures.append((path, error.cause, error.line_or_none))
                if (facts := self.facts[path]) is not None:
                    for op in facts.layer_ops:
                        self.replay(path, key, slot, op)

    def replay(self, path, key, slot, op):
        index = self.index
        context = None
        if index.profiles:
            index.charge(path)
            if not self.remaining:
                index.error(path, "cpp-context-cap", op.line)
            self.remaining -= 1
            context = key, slot
        candidates, evidence, supplied = index.lookup(path, op, key, slot)
        if context:
            identity = path, op.offset, op.form, op.operand
            # Reuse the initial tuple until a second context adds an alternative.
            seen = self.candidates.get(identity)
            if seen is None and len(candidates) <= _MAX_CANDIDATES:
                self.candidates[identity] = candidates
            elif seen != candidates:
                if not isinstance(seen, set):
                    seen = self.candidates[identity] = set(seen or ())
                for hit in candidates:
                    if hit not in seen and len(seen) == _MAX_CANDIDATES:
                        index.error(path, "cpp-site-cap", op.line)
                    seen.add(hit)
        site = LayerSite(path, op.line, op.offset, op.form, evidence)
        index.sink.record(LayerRef("cpp", path, site, op.operand, candidates, cpp_context=context))
        for hit in candidates:
            if hit.kind == "path":
                self.bridges.add(hit.target)
                self.enqueue(hit.target, key, supplied)


def scan_cpp_layers(
    cfg: CppLayerConfig, rules: Sequence[LayerRule], sink: LayerSink, *,
    paths: frozenset[str], eligible: frozenset[str], blocked: Mapping[str, str],
    read: Callable[[Iterable[str]], Iterable[tuple[str, bytes | str | None]]],
    raw_blobs: RawBlobs, extracted: Mapping[str, BlobFacts],
) -> None:
    """Compute explicit closure before deciding which independent flat seeds remain."""
    index = _Index(paths, eligible, blocked, cfg, sink)
    if cfg.search and (bind := getattr(sink, "bind_cpp_search", None)):
        bind(index.probes)
    _Traversal(index, rules, read, raw_blobs, extracted).run(eligible)


class _ClosureSink:
    def record_error(self, error):
        raise LayerInputReadError(error.input_path, error.cause, error.detail, fatal=True)

    def note_source(self, lang, path):
        pass

    def record(self, ref):
        pass


def cpp_profile_closure(cfg, rules, *, paths, eligible, blocked, read) -> frozenset[str]:
    """Return paths reached by real profile states for policy generation."""
    index = _Index(paths, eligible, blocked, cfg, _ClosureSink())
    return _Traversal(index, rules, read, {}, {}).run(eligible, profiles_only=True)
