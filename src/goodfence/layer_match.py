"""Snapshot-only engine access and directed layer matching."""

from __future__ import annotations

import json
import unicodedata
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from functools import lru_cache
from types import MappingProxyType

from goodfence.config_values import SHADER_LANGS, _has_control, matches_any_glob
from goodfence.engine_config import EngineOptions
from goodfence.layer_config import MAX_OPERAND_BYTES, compact_json, is_external_name
from goodfence.model import LayerCandidate, LayerRef, LayerRule, LayerSite, Roles
from goodfence.source_io import LayerInputReadError

ENGINE_LANGS = (*SHADER_LANGS, "csharp")
_LIMITS = {"state": 250_000, "probe": 20_000_000, "contribution": 1_000_000}


class EngineBudget:
    """One expansion and matching budget per measurement."""

    def __init__(self):
        self._counts = {}

    def charge(self, kind: str, n: int = 1) -> None:
        if kind not in _LIMITS or type(n) is not int or n < 0:
            raise ValueError("invalid engine budget charge")
        used = self._counts.get(kind, 0) + n
        if used > _LIMITS[kind]:
            raise LayerInputReadError(".", f"engine-{kind}-cap", fatal=True)
        self._counts[kind] = used

    def matches(self, path, selectors):
        if not selectors:
            return False
        self.charge("probe", len(selectors))
        return _to_path(path, selectors)

    def unmatched(self, selectors, listing):
        missing = set()
        ordered = None
        for pattern in selectors:
            if "*" in pattern or "?" in pattern:
                if ordered is None:
                    ordered = sorted(listing)
                if any(self.matches(path, (pattern,)) for path in ordered):
                    continue
            else:
                self.charge("probe")
                if pattern in listing:
                    continue
            missing.add(pattern)
        return missing


def _fold(path):
    return unicodedata.normalize("NFC", path).casefold()


@dataclass(frozen=True, slots=True)
class EngineContext:
    paths: frozenset[str]
    eligible: frozenset[str]
    dirs: frozenset[str]
    blocked: Mapping[str, str]
    rules: tuple[LayerRule, ...]
    options: EngineOptions
    read_bytes: Callable[[str], bytes]
    read_sources: Callable[[Iterable[str]], Iterator[tuple[str, bytes]]]
    _budget: EngineBudget = field(default_factory=EngineBudget, init=False, repr=False, compare=False)
    _folded: dict[str, list[str]] = field(default_factory=dict, init=False, repr=False, compare=False)
    _issues: dict[str, str] = field(default_factory=dict, init=False, repr=False, compare=False)

    def __post_init__(self):
        for name in ("paths", "eligible", "dirs"):
            object.__setattr__(self, name, frozenset(getattr(self, name)))
        object.__setattr__(self, "rules", tuple(self.rules))
        object.__setattr__(self, "blocked", MappingProxyType(dict(self.blocked)))
        for path in sorted(self.blocked):
            self._issues[_fold(path)] = path
        for path in sorted(self.paths):
            self._folded.setdefault(_fold(path), []).append(path)

    def charge(self, kind: str, n: int = 1) -> None:
        self._budget.charge(kind, n)

    def _check(self, path, fold):
        self.charge("probe")
        if path in self.blocked:
            raise LayerInputReadError(path, self.blocked[path])
        if fold and path not in self.paths and path not in self.dirs:
            blocked = self._issues.get(_fold(path))
            if blocked:
                raise LayerInputReadError(blocked, self.blocked[blocked])

    def lookup(
        self, base: str, operand: str, *, floor: str = ".", parents: bool = False, fold: bool = False,
    ) -> tuple[str, ...]:
        """Join one snapshot probe, checking even components later canceled by ascent."""
        if _has_control(operand):
            raise LayerInputReadError(operand, "unsafe-path")
        if len(operand.encode()) > MAX_OPERAND_BYTES:
            raise LayerInputReadError(operand, "operand-byte-limit", fatal=True)
        parts = [] if base in ("", ".") else base.split("/")
        minimum = [] if floor in ("", ".") else floor.split("/")
        if parts[:len(minimum)] != minimum:
            raise LayerInputReadError(base, "unsafe-path")
        stack = []
        for index, part in enumerate(parts + operand.split("/")):
            if part == ".." and index >= len(parts) and parents and len(stack) > len(minimum):
                stack.pop()
                continue
            if part == "." and index >= len(parts):
                continue
            if (part in ("", ".", "..", ".git", ".goodfence") or ":" in part or "\\" in part
                    or _has_control(part) or part.strip() != part):
                raise LayerInputReadError(operand, "unsafe-path")
            stack.append(part)
            self._check("/".join(stack), fold)
        path = "/".join(stack)
        if path in self.paths:
            return (path,)
        if not fold:
            return ()
        alternatives = self._folded.get(_fold(path), ())
        self.charge("probe", len(alternatives))
        prefix = floor + "/" if minimum else ""
        return tuple(candidate for candidate in alternatives if candidate.startswith(prefix))

    def validate_roots(self, languages: Iterable[str]) -> None:
        languages = set(languages)
        options = self.options
        roots = set()
        if "wgsl" in languages:
            roots.add(options.wgsl.package_root)
            roots.update(p.root for p in options.wgsl.package)
        if "gdshader" in languages:
            roots.add(options.gdshader.project_root)
        if "hlsl" in languages:
            roots.update(options.hlsl.include_roots)
            roots.update(m.root for m in options.hlsl.mount)
            for profile in options.hlsl.search:
                roots.update(profile.include_roots + profile.quote_roots)
        for root in sorted(roots - {"."}):
            self.lookup(".", root)
            if root not in self.dirs:
                raise LayerInputReadError(root, "engine-missing-root")


def _source_in_rule(rule: LayerRule, lang: str, path: str) -> bool:
    return (lang in rule.langs and matches_any_glob(path, rule.from_globs)
            and not matches_any_glob(path, rule.except_from))


def _could_match_below(path: str, selectors: Sequence[str]) -> bool:
    """Check whether a blocked path could hide a descendant matching a selector."""
    components = path.split("/")
    for selector in selectors:
        pattern = selector.split("/")
        matched = [True] + [False] * len(components)
        for index, part in enumerate(pattern):
            if part == "**":
                for pos in range(1, len(matched)):
                    matched[pos] = matched[pos] or matched[pos - 1]
            else:
                matched = [False] + [
                    prior and fnmatchcase(component, part)
                    for prior, component in zip(matched, components)
                ]
            if matched[-1] and (index < len(pattern) - 1 or part == "**"):
                return True
    return False


def _site_order(site: LayerSite) -> tuple[str, int, str, int, str]:
    return (*site.site_key, site.line, site.provenance)


def _unmatched_selectors(rule: LayerRule, sources: set[str], paths: Iterable[str], probes=None) -> tuple[str, ...]:
    unmatched = set()
    for selectors, listing in ((rule.from_globs + rule.except_from, sources), (rule.to_globs, paths)):
        if probes:
            unmatched.update(probes.unmatched(selectors, listing))
            continue
        for selector in selectors:
            hit = (any(matches_any_glob(path, (selector,)) for path in listing)
                   if "*" in selector or "?" in selector else selector in listing)
            if not hit:
                unmatched.add(selector)
    return tuple(sorted(unmatched))


@lru_cache(maxsize=4096)
def _to_path(target: str, selectors: tuple[str, ...]) -> bool:
    return matches_any_glob(target, selectors)


def _python_import_spelling(ref: LayerRef) -> str:
    operand = ref.raw_operand
    if ref.site.form == "py-load":
        try:
            _, operand = json.loads(operand)
        except (TypeError, ValueError, RecursionError):
            return ""
    return operand.partition(".")[0] if isinstance(operand, str) else ""


def _resolve(rule: LayerRule, ref: LayerRef, candidates: set[LayerCandidate]) -> tuple[set[tuple[str, str]], bool]:
    if ref.lang == "python" and rule.to_external:
        if ref.site.provenance == "python-import-name":
            name = _python_import_spelling(ref)
            if not is_external_name("python", name):
                return set(), True
            return ({("external", name)} if name in rule.to_external else set()), False
    endpoints: set[tuple[str, str]] = set()
    disjoint = False
    for candidate in candidates:
        kind, target = candidate.kind, candidate.target
        if kind in {"unknown", "unresolved"}:
            if candidate.owner_kind == "local_unknown_path" and rule.to_external:
                disjoint = True
            elif candidate.owner_kind in {"external", "unknown_external"} and rule.to_globs:
                disjoint = True
            else:
                return set(), True
        elif (kind == "path" and _to_path(target, rule.to_globs)) or (
            kind == "external" and (
                _to_path(target, rule.to_external) if ref.lang == "cpp" else target in rule.to_external)
        ):
            endpoints.add((kind, target))
        else:
            disjoint = True
    return endpoints, bool(endpoints and disjoint) or not candidates


def _cpp_results(rule, fact, matches):
    """Discharge uncertainty inside each group and retain every forbidden endpoint."""
    ref = fact.ref
    unknown = "unresolved", compact_json((ref.site.form, ref.raw_operand))
    proofs = defaultdict(list)
    counts = defaultdict(int)
    sites = {}
    for (key, slot), refs in sorted(fact.groups.items()):
        forbidden = set()
        permitted = False
        uncertain = any(not item.candidates for item in refs)
        candidates = {c for item in refs for c in item.candidates}
        for candidate in sorted(candidates, key=lambda c: (c.kind, c.target, c.owner_kind, c.owner)):
            kind, target = candidate.kind, candidate.target
            if kind in {"unknown", "unresolved"}:
                uncertain = True
            elif matches(target, rule.to_globs if kind == "path" else rule.to_external):
                forbidden.add((kind, target))
            else:
                permitted = True
        if uncertain or permitted and forbidden:
            forbidden.add(unknown)
        if not forbidden:
            continue
        site = min((item.site for item in refs), key=_site_order)
        context = f"{key} slot {slot if slot >= 0 else 'None'}"
        details = sorted({item.site.provenance for item in refs if item.site.provenance})
        if not details:
            details = sorted({ascii(c.target) for c in candidates if c.target}) or ["unresolved"]
        for endpoint in sorted(forbidden):
            if endpoint not in sites or _site_order(site) < _site_order(sites[endpoint]):
                sites[endpoint] = replace(site, provenance=str(site.provenance))
            examples = proofs[endpoint]
            for detail in details:
                counts[endpoint] += getattr(detail, "example_count", 1)
                if len(examples) < 8:
                    preview = getattr(detail, "examples", (detail,))
                    examples.extend(f"{context} {item}" for item in preview[:8 - len(examples)])
    results = {}
    for endpoint, examples in sorted(proofs.items()):
        summary = ", ".join(examples)
        if counts[endpoint] > 8:
            summary += f" ({counts[endpoint] - 8} omitted)"
        evidence = f"{ref.site.form} operand {ascii(ref.raw_operand)}, {summary}"
        results[endpoint] = sites[endpoint], evidence
    return results


def _reference_evidence(ref: LayerRef, owners: set[tuple[str, str]], multiple: bool) -> str:
    display = ascii if ref.lang == "cpp" else repr
    evidence = f"{ref.site.form} operand {display(ref.raw_operand)}"
    if owners:
        label = "possible owners" if multiple else "owner"
        evidence += f", {label}: " + ", ".join(f"{kind} {display(owner)}" for kind, owner in sorted(owners))
    if ref.site.provenance:
        evidence += f" ({ref.site.provenance})"
    return evidence


def _source_role(rule: LayerRule, roles: Roles | None, guard: bool) -> bool:
    if rule.from_role is None:
        return True
    if not roles:
        return False
    source = roles.source
    if guard and "runtime" in source:
        source = (source - {"runtime"}) | {"editor"}
    return rule.from_role in source


def _engine_results(rule, refs, roles, owners, budget):
    """Union certain endpoints and independent uncertainty across all applicable profiles."""
    hits = defaultdict(list)
    applicable = False
    for ref in refs:
        if not _source_role(rule, roles.get(ref.source), ref.editor_guard):
            continue
        applicable = True
        unknown = not ref.candidates
        for candidate in ref.candidates:
            target = candidate.target
            if candidate.kind == "path":
                if not budget.matches(target, rule.to_globs):
                    continue
                if rule.to_role and (target not in roles or rule.to_role not in roles[target].destination):
                    continue
            elif candidate.kind == "external":
                if ref.lang == "hlsl":
                    if not budget.matches(target, rule.to_external):
                        continue
                else:
                    budget.charge("probe", len(rule.to_external))
                    if target not in rule.to_external:
                        continue
            else:
                unknown = True
                continue
            hits[candidate.kind, target].append(ref)
        if unknown:
            hits["unresolved", compact_json((ref.site.form, ref.raw_operand))].append(ref)
    if not applicable:
        return None
    results = {}
    for endpoint, matches in hits.items():
        first = min(matches, key=lambda r: _site_order(r.site))
        profiles = sorted({r.site.provenance for r in matches if r.site.provenance})
        site = replace(first.site, provenance=", ".join(profiles))
        evidence = _reference_evidence(replace(first, site=site), owners, len(owners) > 1)
        results[endpoint] = site, evidence
    return results


def added_line_numbers(old, new):
    """Native Myers alignment, including bytewise LF splitting and the 2048-edit bound."""
    from array import array
    def lines(raw):
        p = (raw if isinstance(raw, bytes) else raw.encode("utf-8", "surrogatepass")).split(b"\n")
        return p[:-1] + [p[-1] + b"\n"] if p[-1] else p[:-1]
    a, b = lines(old), lines(new); start, end = 0, min(len(a), len(b))
    while start < end and a[start] == b[start]: start += 1
    while start < end and a[-1] == b[-1]: a.pop(); b.pop(); end -= 1
    n, m = len(a) - start, len(b) - start; window = range(start + 1, start + m + 1)
    if not n or not m or abs(n - m) > 2048: return set(window)
    trace = []
    for distance in range(min(n + m, 2048) + 1):
        row = array("i", [-1]) * (distance + 1)
        for index in range(distance + 1):
            k = 2 * index - distance; down = trace[-1][index] if index < distance else -1; right = trace[-1][index - 1] if index else -1
            x = max(down if down - k <= m else -1, right + 1 if 0 <= right < n else -1) if distance else 0
            if x < 0: continue
            y = x - k
            while x < n and y < m and a[start + x] == b[start + y]: x += 1; y += 1
            row[index] = x
            if x == n and y == m: return _backtrack(trace, x, y, start, window)
        trace.append(row)
    return set(window)
def _backtrack(trace, x, y, start, window):
    added = set()
    for row in reversed(trace):
        k = x - y; idx = (k + len(row)) // 2
        dn = row[idx] if 0 <= idx < len(row) and row[idx] <= x else -1
        rt = row[idx - 1] if 0 < idx <= len(row) and row[idx - 1] < x else -1
        if dn > rt: x, y = dn, dn - k - 1; added.add(start + y + 1)
        elif rt >= 0: x, y = rt, rt - k + 1
        else: return set(window)
    return added

def _py_targets(toks, cw, lo: int, hi: int, out: dict) -> None:
    i, skip = lo, 0
    while i < hi:
        r = toks[i].raw
        if skip: skip += (r in ("(", "[", "{")) - (r in (")", "]", "}"))
        elif r == "{" or (r in ("(", "[") and i > lo and (toks[i - 1].kind == "IDENT" or toks[i - 1].raw in (")", "]"))): skip = 1
        elif toks[i].kind == "IDENT" and (i == lo or toks[i - 1].raw != ".") and cw[i].startswith("test") and (i + 1 >= hi or toks[i + 1].raw != "."): out[i] = (i + 1, cw[i], False)
        i += 1
def scan_py_class_stmt(toks, cw, lo: int, hi: int, out: dict) -> None:
    if lo >= hi: return
    h = toks[lo].raw
    if h in ("def", "class", "@") or (h == "async" and lo + 1 < hi and toks[lo + 1].raw == "def"): return
    for k in range(lo + 1, hi):
        if toks[k].raw == ":=" and toks[k - 1].kind == "IDENT" and (k - 1 == lo or toks[k - 2].raw != ".") and cw[k - 1].startswith("test"): out[k - 1] = (k, cw[k - 1], False)
    if h == "for" or (h == "async" and lo + 1 < hi and toks[lo + 1].raw == "for"):
        st, d = lo + 1 + int(h == "async"), 0
        for k in range(st, hi):
            d += (toks[k].raw in ("(", "[", "{")) - (d > 0 and toks[k].raw in (")", "]", "}"))
            if not d and toks[k].raw == "in": _py_targets(toks, cw, st, k, out); return
        return
    if h in ("with", "except") or (h == "async" and lo + 1 < hi and toks[lo + 1].raw == "with"):
        k, d = lo + 1 + int(h == "async"), 0
        while k < hi:
            d += (toks[k].raw in ("(", "[", "{")) - (d > 0 and toks[k].raw in (")", "]", "}"))
            if not d and toks[k].raw == "as":
                end, td = k + 1, 0
                while end < hi and (td or toks[end].raw not in (",", ":")): td += (toks[end].raw in ("(", "[", "{")) - (td > 0 and toks[end].raw in (")", "]", "}")); end += 1
                _py_targets(toks, cw, k + 1, end, out); k = end; continue
            k += 1
        return
    if h in ("import", "from"):
        imp = next((k for k in range(lo, hi) if toks[k].raw == "import"), -1); k = imp + 1 if imp >= 0 else hi
        while k < hi:
            if toks[k].kind == "IDENT" and k + 2 < hi and toks[k + 1].raw == "as" and toks[k + 2].kind == "IDENT":
                if cw[k + 2].startswith("test"): out[k + 2] = (k + 3, cw[k + 2], False)
                k += 3; continue
            if toks[k].kind == "IDENT" and cw[k].startswith("test") and (k == imp + 1 or toks[k - 1].raw != "."): out[k] = (k + 1, cw[k], False)
            k += 1
        return
    d, eqs, colon = 0, [], -1
    for k in range(lo, hi):
        r = toks[k].raw; d += (r in ("(", "[", "{")) - (d > 0 and r in (")", "]", "}"))
        if not d and r == "=": eqs.append(k)
        elif not d and r == ":" and colon < 0 and not eqs: colon = k
    if colon >= 0:
        a, b = lo, colon
        while a + 2 <= b and toks[a].raw == "(" and toks[b - 1].raw == ")": a, b = a + 1, b - 1
        if b == a + 1 and toks[a].kind == "IDENT" and cw[a].startswith("test"): out[a] = (a + 1, cw[a], False)
    else:
        prev = lo
        for eq in eqs: _py_targets(toks, cw, prev, eq, out); prev = eq + 1
def parse_py_class_bases(toks, cw, open_i: int, close_i: int) -> list[str]:
    bases, start, d = [], open_i + 1, 0
    for k in range(open_i + 1, close_i + 1):
        if k < close_i:
            d += (toks[k].raw in ("(", "[", "{")) - (d > 0 and toks[k].raw in (")", "]", "}"))
            if d or toks[k].raw != ",": continue
        seg = toks[start:k]
        if seg and seg[0].kind == "IDENT" and not any(t.raw == "=" for t in seg) and (len(seg) == 1 or seg[1].raw == "["): bases.append(cw[start])
        start = k + 1
    return bases
