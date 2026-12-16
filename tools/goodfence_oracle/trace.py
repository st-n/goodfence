"""Clang 21 -dI line-control reader and independent dependency comparison."""
from __future__ import annotations

import ast
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
import os
import re

from goodfence.config import CppLayerConfig
from goodfence.langs._cpp_resolve import _Index
from goodfence.langs._cpp_scan import scan_cpp_ops
from goodfence.model import CPP_OP_COMPUTED, CPP_OP_TRIGRAPH_UNCERTAIN

_MARK = re.compile(r'^# (\d+) ("(?:[^"\\]|\\.)*")((?: [1-4])*)$')
_ECHO = re.compile(r'^#(include|include_next|import|embed) (["<].*[">])(?: .*)? /\* clang -E -dI \*/$')
_REMAP = re.compile(r'^\s*#\s*(?:line\s+)?(\d+)(?:\s+(".*?"))?')


def make_paths(output):
    """Read escaped spaces, hashes, dollars, backslashes and continuations."""
    target, sep, deps = output.replace("\\\n", " ").partition(":")
    if not sep or target != "goodfence_oracle":
        raise ValueError("unexpected Make output")
    return {re.sub(r"\\([ #\\])", r"\1", name).replace("$$", "$")
            for name in re.findall(r"(?:\\.|[^\s\\])+", deps)}


@lru_cache(maxsize=256)
def physical_lines(path):
    return path.read_text(encoding="utf-8-sig").split("\n")


@dataclass
class Frame:
    name: str
    path: str | None
    system: bool = False
    origin: str = ""
    slot: int | None = None
    line: int = 1
    delta: int = 0
    occurrences: Counter = field(default_factory=Counter)
    pending: dict | None = None

    def position(self, root, name, number, flags):
        if self.path and not flags.intersection({1, 2}):
            # Clang also emits unflagged same-file markers to skip long gaps.
            lines = physical_lines(root / self.path)
            for i in range(max(0, self.line - 1), len(lines)):
                if name == self.name and i >= max(self.line, number + self.delta):
                    break
                remap = _REMAP.match(lines[i])
                if remap and int(remap[1]) == number and (not remap[2] or ast.literal_eval(remap[2]) == name):
                    self.delta = i + 2 - number
                    break
            else:
                if name != self.name:
                    raise ValueError(f"unattributable remap {name!r} in {self.path}")
        self.name = name
        self.line = number + self.delta
        self.system = self.system or 3 in flags


# Clang writes raw literals verbatim, then advances the presumed line again
# using padding or a marker. Newlines inside a single token do not count.
_STRING = re.compile(r"""(?:u8|[LuU])?R"([^ ()\\\t\r\n]{0,16})\(|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""")


def output_lines(output):
    end = None
    for row in output.split("\n"):
        if end is None and ('R"' not in row or row.startswith("#")):
            yield row
            continue
        pos = 0
        if end is not None:
            pos = row.find(end)
            if pos < 0:
                continue
            pos += len(end)
            end = None
        else:
            yield row
        while match := _STRING.search(row, pos):
            pos = match.end()
            if match[1] is None:
                continue
            terminator = ")" + match[1] + '"'
            close = row.find(terminator, pos)
            if close < 0:
                end = terminator
                break
            pos = close + len(terminator)
    if end is not None:
        raise ValueError("truncated raw string in preprocessed output")


def parse_trace(output, root, tracked, forced=(), *, events=None, skipped="", chain=(),
                entry_slot=None, stubs=(), quote_count=0):
    """Count echoes immediately. A guard-elided echo need never get an enter marker."""
    stack, echoes = [], []
    events = [] if events is None else events

    def normalize(name):
        return os.path.relpath(name, root) if os.path.isabs(name) else os.path.normpath(name)

    def supplied(parent, site, path):
        if not path or site is None:
            return None
        spelling = site["spelling"]
        tail = spelling[1:-1]
        successor = site.get("form") == "cpp-include-next"
        if not successor and spelling.startswith('"') and parent.path:
            if os.path.normpath(os.path.join(os.path.dirname(parent.path), tail)) == path:
                return parent.slot
        start = parent.slot + 1 if successor and parent.slot is not None else 0
        if not successor and spelling.startswith("<"):
            start = quote_count
        return next((i for i, folder in enumerate(chain) if i >= start and
                     os.path.normpath(os.path.join(folder, tail)) == path), None)

    sites, synthetic, visited = [], [], set()
    for row in output_lines(output):
        if marker := _MARK.fullmatch(row):
            number = int(marker[1])
            name = ast.literal_eval(marker[2])
            flags = set(map(int, marker[3].split()))
            if not stack or 1 in flags:
                rel = normalize(name)
                path = rel if rel in tracked else None
                slot = entry_slot if not stack else supplied(stack[-1], stack[-1].pending, path)
                if stack and stack[-1].pending is not None:
                    stack[-1].pending.update(owner_slot=slot, owner_system=3 in flags,
                                             owner_tracked=bool(path))
                    stack[-1].pending["owner"] = path or name
                    stack[-1].pending = None
                frame = Frame(name, path, 3 in flags, path or name, slot, number)
                events.append(dict(event="enter", path=frame.origin, depth=len(stack), line=number,
                                   system=frame.system, slot=slot))
                stack.append(frame)
                if path:
                    visited.add(path)
            else:
                if 2 in flags:
                    if len(stack) < 2:
                        raise ValueError("unmatched return marker")
                    events.append(dict(event="return", path=stack.pop().origin, depth=len(stack)))
                    if name != stack[-1].name:
                        raise ValueError("return to wrong file")
                stack[-1].position(root, name, number, flags)
                if stack[-1].delta:
                    events.append(dict(event="remap", path=stack[-1].origin, line=stack[-1].line,
                                       presumed=name, presumed_line=number))
            continue
        if not stack:
            if row:
                raise ValueError("unattributable compiler output")
            continue
        frame = stack[-1]
        frame.pending = None
        if echo := _ECHO.fullmatch(row):
            spelling = echo[2]
            form = "cpp-" + echo[1].replace("_", "-")
            if frame.name in ("<built-in>", "<command line>") and frame.path is None:
                if len(synthetic) >= len(forced) or spelling[1:-1] != forced[len(synthetic)]:
                    raise ValueError(f"unexpected synthetic load {row}")
                frame.pending = {"origin": frame.name, "spelling": spelling, "order": len(synthetic)}
                synthetic.append(frame.pending)
            elif frame.path:
                key = frame.line, form
                if not 1 <= frame.line <= len(physical_lines(root / frame.path)):
                    raise ValueError(f"unattributable site {key} in {frame.path}")
                frame.pending = dict(path=frame.path, line=frame.line, form=form, spelling=spelling,
                                     occurrence=frame.occurrences[key], system=frame.system)
                frame.occurrences[key] += 1
                sites.append(frame.pending)
            else:
                frame.pending = dict(spelling=spelling, form=form)
            frame.pending.update(stack=[x.origin for x in stack], origin_slot=frame.slot,
                                 presumed=frame.name, presumed_line=frame.line-frame.delta)
            if not any(x.origin == "<built-in>" for x in stack):
                echoes.append((len(stack), frame.pending))
        elif row.endswith("/* clang -E -dI */"):
            raise ValueError(f"unsupported directive {row!r}")
        frame.line += 1
    if len(stack) != 1 or len(synthetic) != len(forced):
        raise ValueError("incomplete include stack or missing forced input")
    # -H excludes the forced prefix. Only use a complete, order-verified alignment.
    hits = [(len(m[1]), m[2]) for row in skipped.splitlines()
            if (m := re.fullmatch(r"(\.+) (.+)", row))]
    if len(hits) == len(echoes) and all(
            depth == d and ("owner" not in e or normalize(e["owner"]) == normalize(owner))
            for (depth, owner), (d, e) in zip(hits, echoes)):
        for (_, owner), (_, site) in zip(hits, echoes):
            if "owner" not in site:
                site.update(guard_elided=True, skipped_path=normalize(owner))
    system_paths = {normalize(e["path"]) for e in events if e["event"] == "enter" and e["system"]}
    for site in sites:
        raw = site.get("owner") or site.get("skipped_path")
        if stubs and raw and str((root / raw).resolve()) in stubs:
            site["stub"] = str((root / raw).resolve())
        elif site.get("guard_elided") and site["skipped_path"] not in tracked:
            site["known_system"] = site["skipped_path"] in system_paths
    return sites, synthetic, visited


ABSENT = ("generated_stub_checked", "system", "guard_elided", "unclassified")


def classify(site, candidates):
    """Partition once, retaining orthogonal predictions even with no owner marker."""
    owners = [c.target for c in candidates if c.kind == "path"]
    actual = site.get("owner")
    site.update(predicted=[[c.kind, c.target] for c in candidates],
                ambiguous=len(set(owners)) > 1, actual_member=actual in owners if actual else None,
                unresolved=not candidates or any(c.kind == "unresolved" for c in candidates))
    if site.get("extraction"):
        return site["extraction"]
    if site.get("stub"):
        site["stub_result"] = [c.kind for c in candidates]
        site["stub_match"] = (len(candidates) == 1 and candidates[0].kind in ("generated", "external")
                              and candidates[0].target == site["spelling"][1:-1])
        return ABSENT[0]
    if not actual:
        return ABSENT[1] if site.get("known_system") else ABSENT[2] if site.get("guard_elided") else ABSENT[3]
    if site["ambiguous"]:
        return "ambiguous"
    if site["unresolved"] or len(candidates) != 1:
        return "unresolved"
    if owners:
        if owners[0] != actual or not site["owner_tracked"]:
            site["wrong"] = "wrong_owner_path"
        return "path_checked"
    if candidates[0].kind == "external":
        if site["owner_tracked"]:
            site["wrong"] = "wrong_owner_external_vs_tracked"
        return "external_checked"
    site["unresolved"] = True
    return "unresolved"


def policy(cfg):
    extra = {}
    if "search" in cfg:
        from goodfence.config_values import CppSearch
        extra["search"] = tuple(CppSearch(**{k: tuple(v) if isinstance(v, list) else v
                                             for k, v in p.items()}) for p in cfg["search"])
    for key in ("generated_headers", "uht_generated_headers"):
        if key in cfg:
            extra[key] = tuple(cfg[key]) if isinstance(cfg[key], list) else cfg[key]
    return CppLayerConfig(tuple(cfg.get("flat_roots", cfg["roots"])),
                          tuple(cfg.get("internal_headers", ())), tuple(cfg.get("external_headers", ())), **extra)


def full_check(root, tracked, cfg, rules=None, eligible=None):
    """Run the production traversal and collector over every physical seed, including inactive arms."""
    from goodfence.langs._cpp_resolve import scan_cpp_layers
    from goodfence.layers import LayerCollector
    from goodfence.model import LayerRule

    if rules is None:
        rules = (LayerRule("observe", ("cpp",), ("**",), ("**",), (), (), True, "oracle"),)
    eligible = tracked if eligible is None else eligible
    groups, visited = {}, set()

    class Collector(LayerCollector):
        def note_source(self, lang, path):
            visited.add(path)
            super().note_source(lang, path)

        def record(self, ref):
            super().record(ref)
            ident = (ref.lang, ref.source, ref.site.offset, ref.site.form, ref.raw_operand,
                     ref.is_dev, ref.is_build, ref.target_scope)
            context = getattr(ref, "cpp_context", None) or ("FLAT", None)
            groups.setdefault(ident, {})[context] = [(c.kind, c.target) for c in ref.candidates]

    sink = Collector(rules, all_repo_paths=tracked, excluded_paths=tracked-eligible)
    scan_cpp_layers(policy(cfg), rules, sink, paths=tracked, eligible=eligible, blocked={},
                    read=lambda names: ((p, (root / p).read_bytes()) for p in names),
                    raw_blobs={}, extracted={})
    measured = sink.finish()
    indeterminate = {(s.file, s.offset, s.form) for edge, record in measured.edge_records.items()
                     if edge.kind == "unresolved" for s in record.sites}
    physical = []
    for key, contexts in sorted(groups.items()):
        concrete = [{v for k, v in hits if k == "path"} for hits in contexts.values()]
        ambiguous = any(len(s) > 1 for s in concrete)
        physical.append(dict(identity=key, contexts=list(contexts.items()), ambiguous=ambiguous,
                             variants=not ambiguous and len(set().union(*concrete)) > 1,
                             unresolved=key[1:4] in indeterminate or any(
                                 not hits or any(k == "unresolved" for k, _ in hits) for hits in contexts.values())))
    return dict(physical=physical, visited=sorted(visited), errors=[str(e) for e in measured.input_errors],
                status=measured.status, edges=sorted(json.loads(k.canonical_json()) for k in measured.edges))


class RecordingSink:
    def __init__(self, root, tracked, roots, external=(), *, cfg=None, profile="FLAT"):
        self.root = root
        self.cfg = cfg or CppLayerConfig(tuple(roots), (), tuple(external))
        self.index = _Index(tracked, tracked, {}, self.cfg, self)
        self.profile = profile
        self.before = _Index(tracked, tracked, {}, CppLayerConfig(()), self)
        self.by_site = defaultdict(list)
        self.observed = set()

    def record_error(self, err):
        raise ValueError(str(err))

    def record(self, path):
        data = (self.root / path).read_bytes()
        if hasattr(self.index, "lookup"):
            ops, errors = scan_cpp_ops(data, dialect="c" if path.endswith(".c") else "cpp")
        else:
            ops, errors = scan_cpp_ops(data)
        if errors:
            raise ValueError(f"{path} {errors}")
        for op in ops:
            self.by_site[path, op.line, op.form].append(op)

    def score(self, sites, visited):
        for path in sorted(visited):
            self.record(path)
        literals, before = [], 0
        for position, site in enumerate(sites):
            path = site["path"]
            key = path, site["line"], site["form"]
            ordinal = site["occurrence"]
            identity = (*key, ordinal)
            ops = self.by_site.get(key, ())
            candidates = ()
            site.update(profile=self.profile, predicted_slot=None, ordinal=position)
            if ordinal >= len(ops):
                site["extraction"] = "missing"
            else:
                op = ops[ordinal]
                self.observed.add(identity)
                site.update(offset=op.offset, operand=op.operand,
                            identity=["cpp", path, op.offset, op.form, op.operand, False, False, ""])
                if op.flags & CPP_OP_TRIGRAPH_UNCERTAIN:
                    site["extraction"] = "lexical_uncertainty"
                elif op.flags & CPP_OP_COMPUTED:
                    site["extraction"] = "computed"
                elif op.literal_or_none is None or op.operand != site["spelling"]:
                    site["extraction"] = "missing"
                else:
                    literals.append([*identity, site["spelling"]])
                    before += self.before.resolve(path, op)[0][0].kind == "unresolved"
                if hasattr(self.index, "lookup"):
                    candidates, cause, slot = self.index.lookup(path, op, self.profile, site.get("origin_slot"))
                    site["predicted_slot"] = slot
                else:
                    candidates, cause = self.index.resolve(path, op)
                site["evidence"] = str(cause)
            site["classification"] = classify(site, candidates)
        extras = [(*k, i, op.operand) for k, ops in self.by_site.items() for i, op in enumerate(ops)
                  if (*k, i) not in self.observed]
        return dict(missing=[s for s in sites if s.get("extraction") in ("missing", "lexical_uncertainty")],
                    computed=[s for s in sites if s.get("extraction") == "computed"],
                    literals=literals, inactive_extras=extras, ambiguous=[s for s in sites if s["ambiguous"]],
                    unresolved=[s for s in sites if s["unresolved"] and not s.get("extraction")],
                    unresolved_before=before, wrong_owner=[s for s in sites if s.get("wrong")])
