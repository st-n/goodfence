"""Offline Unreal policy generation. Only the checked snapshot supplies ownership."""
from __future__ import annotations

import json
import math
import posixpath as path
import re
import tomllib
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field, replace
from hashlib import sha256
from itertools import chain, product

from goodfence import compdb, git_io, layer_config, source_io
from goodfence.config_values import CONFIG_REL, CppLayerConfig, CppSearch, matches_any_glob
from goodfence.cycles import compute_sccs
from goodfence.langs import _cpp_resolve as cpp
from goodfence.model import LayerRule, PackageGraph

_MARK = "# goodfence-ue-inventory-sha256="
_VIS = ("Private", "Internal", "Public", "Classes")
_GROUP = {role: group for group, roles in {
    "S": "Runtime RuntimeNoCommandlet RuntimeAndProgram", "K": "CookedOnly", "V": "ServerOnly",
    "C": "ClientOnly ClientOnlyNoCommandlet", "P": "Program",
    "E": "Editor EditorNoCommandlet EditorAndProgram UncookedOnly Developer DeveloperTool",
}.items() for role in roles.split()}


def _digest(value):
    return sha256(layer_config.compact_json(value).encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class UEProposal:
    cpp: CppLayerConfig
    rules: tuple[LayerRule, ...]
    inventory: tuple[tuple[str, str, str, str], ...]
    inventory_sha256: str
    audits: tuple[tuple[str, int], ...]
    manual: tuple[tuple[str, int], ...]
    recommendations: tuple[tuple[str, ...], ...]
    status_code: int
    reports: tuple[tuple, ...] = ()
    _snapshot: object = field(default=None, repr=False, compare=False)
    _db: compdb.DBProposal | None = field(default=None, repr=False, compare=False)
    _pins: tuple = field(default=(), repr=False, compare=False)
    _required_unknowns: frozenset[str] = field(default=frozenset(), repr=False)

    def verify_inputs(self) -> None:
        if self.status_code == 2 or any(compdb._read(p.path, False, p.size)[0] != p for p in self._pins):
            raise ValueError("invalid Unreal inputs")
        if self._db:
            self._db.verify_inputs()
        self._snapshot.verify()

    def disclosures(self, config):
        """Individual additions for the verification diagnostic stream."""
        for r in config.layer_rules:
            if r.id.startswith("ue-internal-"):
                yield from (("except_from", r.id, s) for s in r.except_from)
        if config.cpp:
            yield from (("external", s) for s in config.cpp.external_headers)
            for s in config.cpp.generated_headers:
                stale = any(p == s or p.endswith("/" + s) for p in self._snapshot.all_repo_paths)
                yield ("stale-generated" if stale else "generated", s)

    def render_toml(self) -> str:
        if self.status_code == 2:
            return ""
        header = _MARK + self.inventory_sha256 + "\n"
        if self.manual:
            header += "# Partial proposal - review required\n"
        if not self.rules:
            return header
        return header + layer_config.format_cpp_config(self.cpp) + "\n\n" + layer_config.format_layer_rules(self.rules)


def _validate(value, depth=0):
    if isinstance(value, (dict, list)):
        if depth >= 32:
            raise ValueError
        for item in chain(value, value.values()) if isinstance(value, dict) else value:
            _validate(item, depth + 1)
    elif isinstance(value, str):
        value.encode()
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError


def _parents(p):
    while p := path.dirname(p):
        yield p


def _discover(snap, pins, manual, reports):
    paths = snap.all_repo_paths

    def relevant(p):
        return p.lower().endswith((".uproject", ".uplugin")) or p.lower().split("/")[0] in ("source", "plugins")

    if any(map(relevant, snap.blocked)):
        raise ValueError
    names = paths | snap.dirs
    if len(set(map(compdb._fold, names))) != len(names):
        manual["path-collision"] += 1
    descriptors = sorted(p for p in paths if p.lower().endswith((".uproject", ".uplugin")))
    owners, declared, plugins, inventory = {}, {}, set(), []
    remaining, rows = 16 << 20, 4096
    if len(descriptors) > 1024:
        raise ValueError
    for p in descriptors:
        raw = snap.read_bytes(p)
        if snap.tree_oid is None:
            pin, data = compdb._read(snap.repo / p, False, min(remaining, 1 << 20))
            if raw != data:
                raise ValueError
            pins.append(pin)
        remaining -= len(raw)
        doc = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=compdb._object)
        _validate(doc)
        if remaining < 0 or not isinstance(doc, dict) or not isinstance(modules := doc.get("Modules", []), list):
            raise ValueError
        root, name = path.dirname(p), compdb._fold(path.splitext(path.basename(p))[0])
        if root in owners or not re.fullmatch(r"[^/]+\.uproject|Plugins/.+/[^/]+\.uplugin", p):
            manual["descriptor-layout"] += 1
        if root and name in plugins:
            manual["duplicate-plugin"] += 1
        if root:
            plugins.add(name)
            if not modules:
                reports.append(("content-plugin", p))
        owners[root] = p
        inventory.append((p, "", "", ""))
        rows -= len(modules)
        if rows < 0:
            raise ValueError
        for row in modules:
            if not isinstance(row, dict) or not all(isinstance(row.get(k), str) and row[k] for k in ("Name", "Type")):
                raise ValueError
            key = root, row["Name"]
            if key in declared or row["Type"] not in _GROUP:
                manual["duplicate-or-unknown-role"] += 1
            declared[key] = row["Type"]
    if any(a in owners for root in owners for a in _parents(root)):
        manual["nested-plugin"] += 1
    if "" not in owners:
        manual["missing-project"] += 1
    mods, seen = {}, set()
    for p in sorted(p for p in paths if p.lower().endswith((".build.cs", ".target.cs"))):
        d = path.dirname(p)
        m = path.basename(d)
        if p.lower().endswith(".target.cs"):
            if m != "Source" or path.dirname(d) not in owners or not re.fullmatch(r".+\.Target\.cs", path.basename(p)):
                manual["invalid-marker"] += 1
            continue
        root = next((a for a in _parents(d) if a in owners), "")
        source = path.join(root, "Source/")
        if (root not in owners or not d.startswith(source) or not re.fullmatch("[A-Za-z_][A-Za-z_0-9]*", m)
                or p != f"{d}/{m}.Build.cs" or not compdb._literal(d)):
            manual["invalid-marker"] += 1
            continue
        role = declared.pop((root, m), "ThirdParty" if d == source + "ThirdParty/" + m else "")
        if not role or m.lower() in seen:
            manual["untyped-or-duplicate-module"] += 1
        seen.add(m.lower())
        mods[d] = root, m, _GROUP.get(role, "")
        inventory.append((owners[root], m, p, role))
    reports.extend(("missing-marker", root, m) for root, m in declared)
    if declared:
        manual["descriptor-only-module"] += len(declared)
    if any(a in mods for d in mods for a in _parents(d)):
        manual["nested-module"] += 1
    files = defaultdict(list)
    for p in sorted(paths):
        if cpp._suffix(p) in cpp.CPP_SEEDS and relevant(p):
            d = next((a for a in _parents(p) if a in mods), None)
            if not d:
                manual["unplaced-source"] += 1
                reports.append(("unplaced-source", p))
            else:
                files[d].append(p)
    return tuple(sorted(inventory)), mods, files


def _chunks(items):
    items = sorted(set(items))
    return [tuple(items[i:i+256]) for i in range(0, len(items), 256)]


def _ids(family, mod=("", "", ""), group=""):
    return f"ue-{family}-{_digest((*mod[:2], family, group))[:20]}"


def _rules(mods, files, dirs):
    active = {d + "/**": mods[d][2] for d in files}

    def emit(tag, sources, targets, mod=("", "", ""), group=""):
        pairs = product(_chunks(sources), _chunks(targets))
        for i, (src, dst) in enumerate(pairs, 1):
            key = f"{_ids(tag, mod, group)}-{i:03}"
            local, sdk = ((), dst) if group == "sdk" else (dst, ())
            reason = f"Unreal {tag} rules forbid direct dependencies on {mod[1] or group} from these sources."
            yield LayerRule(key, ("cpp",), src, local, sdk, (), True, reason)

    for d, mod in mods.items():
        for vis in _VIS[:2]:
            dest = d + "/" + vis
            if dest in dirs:
                surface = {d + "/*" + path.splitext(p)[1] for p in files.get(d, ())
                           if path.dirname(p) == d and cpp._suffix(p) in cpp._HEADERS}
                surface.update(f"{d}/{v}/**" for v in _VIS[2:]
                               if any(p.startswith(f"{d}/{v}/") for p in files.get(d, ())))
                yield from emit(vis.lower(), active.keys() - {d + "/**"}, [dest + "/**"], mod)
                yield from emit("surface-" + vis.lower(), surface, [dest + "/**"], mod)
    for target, sources in {"E": "SKVC", "P": "SKVC", "K": "S", "V": "SKC", "C": "SKV", "sdk": "SKVC"}.items():
        tag = {"E": "tools", "P": "program", "sdk": "editor-sdk"}.get(target, "target")
        dst = [d + "/**" for d in mods if mods[d][2] == target]
        if target == "sdk":
            dst = ["UnrealEd/**", "KismetCompiler/**"]
        yield from emit(tag, [d for d, g in active.items() if g and g in sources], dst, group=target)


def _policy(mods, files, rules, db, snap, inputs, reports, manual):
    profiles = list(db.profiles) if db else []
    base = CppLayerConfig((), uht_generated_headers=True, search=tuple(profiles))
    reached = cpp.cpp_profile_closure(base, rules, **inputs) if db else set()
    internal = {m + "/**" for _, m, _ in mods.values()}
    public, headers = defaultdict(set), set()
    for d, seeds in files.items():
        roots = tuple(f"{d}/{v}" for v in _VIS if f"{d}/{v}" in snap.dirs) + (d,)
        orphan = []
        for p in seeds:
            if cpp._suffix(p) not in cpp._HEADERS:
                continue
            headers.add(p)
            if db and p not in reached:
                if not compdb._literal(p):
                    manual["unsafe-header-selector"] += 1
                orphan.append(p)
            for root in roots:
                if p.startswith(root + "/"):
                    rel = p[len(root)+1:]
                    first, slash, _ = rel.partition("/")
                    if slash and layer_config.is_external_name("cpp", first):
                        internal.add(first + "/**")
                    if (root != d and root.endswith(("/Public", "/Classes"))) or root == d and not slash:
                        public[rel].add(p)
        for i, chunk in enumerate(_chunks(orphan if db else [d + "/**"]), 1):
            profiles.append(CppSearch(f"{_ids('search', mods[d])}-{i:03}", chunk, roots))
    reports.extend(("ambiguous-public", name, *sorted(ps)) for name, ps in public.items() if len(ps) > 1)
    roots = {r for s in profiles for r in s.quote_roots + s.include_roots + s.system_roots}
    evidence = {path.basename(p) for p in snap.all_repo_paths if (path.dirname(p) or ".") in roots}
    eligible = set(map(path.basename, snap.eligible_paths))
    internal.update(name for name in set(map(path.basename, headers)) - evidence
                    if name in layer_config.STANDARD_HEADERS or name not in eligible)
    return replace(base, internal_headers=tuple(sorted(internal)), search=tuple(sorted(profiles, key=lambda s: s.id)))


def _cycle(component, edges):
    members = set(component)
    for start in component:
        queue, seen = deque([(start,)]), {start}
        while queue:
            route = queue.popleft()
            for end in edges[route[-1]]:
                if end == start:
                    yield route + (end,)
                    queue.clear()
                    break
                if end in members and end not in seen:
                    queue.append(route + (end,))
                    seen.add(end)


class _Audit(cpp._ClosureSink):
    def __init__(self):
        self.scanned, self.unknown, self.edges = set(), set(), set()
        self.required = set()
        self.generated, self.last = {}, Counter()

    def note_source(self, lang, path):
        self.scanned.add(path)

    def record(self, ref):
        p, site, raw = ref.source, ref.site, ref.raw_operand
        if site.form.startswith(("cpp-include", "cpp-import")):
            self.last[p] = max(self.last[p], site.offset)
        for hit in ref.candidates:
            if hit.kind == "path":
                self.edges.add((p, hit.target))
            if hit.kind == "unresolved":
                self.unknown.add((p, site.offset, raw))
                if (len(raw) >= 2 and raw[0] + raw[-1] in ('""', '<>') and site.provenance.startswith((
                        "missing internal header", "tracked takeover ", "cpp-root-evidence ",
                        "invalid UHT generated header use", "suffix evidence "))):
                    self.required.add(raw[1:-1])
        if raw.endswith(('.generated.h"', '.generated.h>')):
            self.generated[p, site.offset] = site.line, raw, site.provenance

    def summarize(self, mods, files, reports, recommendations):
        counts = Counter(p for p, _ in self.generated)
        for (p, offset), (line, raw, proof) in self.generated.items():
            kind = ("uht-candidate" if proof == "UHT generated header" else
                    "tracked-takeover" if "takeover" in proof or "owner " in proof else "uht-mismatch")
            reports.append((kind, p, line, raw))
            if counts[p] > 1:
                reports.append(("uht-duplicate", p, line))
            if self.last[p] > offset:
                reports.append(("uht-non-final", p, line))
        graph, incoming, outgoing = defaultdict(set), Counter(), Counter()
        owner = {p: d for d, seeds in files.items() for p in seeds}
        for p, q in self.edges:
            a, b = (owner.get(file) or next((d for d in _parents(file) if d in mods), None) for file in (p, q))
            if cpp._suffix(q) in cpp._HEADERS:
                incoming[q] += 1
            if a and cpp._suffix(p) in cpp._HEADERS and (path.dirname(p) == a or
                    p.startswith((a + "/Public/", a + "/Classes/"))):
                outgoing[p] += 1
            if a and b and a != b:
                graph[a].add(b)
                reports.append(("cross-module", p, q))
                if mods[a][0] and not mods[b][0]:
                    recommendations.append(("portability", p, q))
        reports.extend(("public-outgoing", p, n) for p, n in outgoing.items())
        reports.extend(("incoming", -n, p) for n, p in sorted((-n, p) for p, n in incoming.items())[:20])
        edges = {a: tuple(sorted(bs)) for a, bs in graph.items()}
        for comp in compute_sccs(PackageGraph("UE", "cpp", tuple(mods), edges)).sccs:
            reports.append(("scc", comp, min(_cycle(comp, edges), key=lambda r: (len(r), r))))


def propose_unreal(snapshot, db=None) -> UEProposal:
    manual, reports, pins, rec = Counter(), [], [], []
    try:
        inventory, mods, files = _discover(snapshot, pins, manual, reports)
        inputs = dict(paths=snapshot.all_repo_paths, eligible=snapshot.eligible_paths,
                      blocked=snapshot.blocked, read=snapshot.source_bytes)
        seeds = {p for group in files.values() for p in group}
        if db:
            db.verify_inputs()
            manual.update(dict(db.manual))
            tus = {p for p in seeds | snapshot.eligible_paths if cpp._suffix(p) in cpp._TUS}
            if missing := tus - {p for p, _ in db.tu_chains}:
                manual["uncovered-tu"] += len(missing)
            reports.extend(("other-tu", p) for p in tus - seeds)
        # Every distinct module already requires one prefix. Avoid quadratic rule expansion past this cap.
        rules = () if len(mods) > 256 else tuple(sorted(_rules(mods, files, snapshot.dirs), key=lambda r: r.id))
        cfg = _policy(mods, files, rules, db, snapshot, inputs, reports, manual)
        sizes = {"rules": len(rules), "profiles": len(cfg.search), "headers": len(cfg.internal_headers)}
        for name, size in sizes.items():
            if not 1 <= size <= 256:
                manual[name + "-limit"] += 1
                reports.append((name + "-total", size))
        audit = _Audit()
        if not manual:
            scan = UEProposal(cfg, rules, inventory, _digest(inventory), (), (), (), 0)
            try:
                layer_config.parse_layers(tomllib.loads(scan.render_toml())["layers"], ("cpp",))
            except ValueError:
                manual["unrepresentable-policy"] += 1
        if not manual:
            cpp.scan_cpp_layers(cfg, rules, audit, **inputs, raw_blobs={}, extracted={})
            audit.summarize(mods, files, reports, rec)
            reports.extend(("unresolved", *u) for u in audit.unknown)
            if hidden := seeds - audit.scanned:
                manual["hidden-seed"] += len(hidden)
        counts = Counter(dict(db.audits) if db else {}, unresolved=0)
        counts.update(r[0] for r in reports)
        result = UEProposal(cfg, () if manual else rules, inventory, _digest(inventory), tuple(sorted(counts.items())),
                            tuple(sorted(manual.items())), tuple(sorted(rec)), int(bool(manual)),
                            tuple(sorted(reports)), snapshot, db, tuple(pins), frozenset(audit.required))
        result.verify_inputs()
        return result
    except compdb._ERRORS:
        return UEProposal(CppLayerConfig(()), (), (), "", (), (("invalid-input", 1),), (), 2)


def _policy_text(snapshot):
    if snapshot.tree_oid is not None:
        text, err = git_io.read_git_file(snapshot.repo, snapshot.tree_oid, CONFIG_REL)
        if err:
            raise ValueError("cannot read Unreal policy")
        return text or ""
    try:
        return source_io.safe_read_repo_file(snapshot.repo, CONFIG_REL).decode()
    except FileNotFoundError:
        return ""


def verify_unreal(proposal, config, snapshot) -> tuple[str, ...]:
    """Compare with freshly generated policy. The CLI separately enforces HEAD and worktree pins."""
    drift = set()
    if snapshot is not proposal._snapshot:
        fresh = propose_unreal(snapshot, proposal._db)
        if (fresh.inventory, fresh.rules, fresh.cpp) != (proposal.inventory, proposal.rules, proposal.cpp):
            drift.add("stale-proposal")
        proposal = fresh
    proposal.verify_inputs()
    if proposal.status_code:
        drift.add("incomplete")
    text = _policy_text(snapshot)
    marker = _MARK + proposal.inventory_sha256
    markers = [s.strip() for s in text.splitlines() if s.strip().startswith(_MARK)]
    # A marker inside a multiline TOML value is data, not a drift comment.
    if markers != [marker] or tomllib.loads(text.replace(marker, "#")) != tomllib.loads(text):
        drift.add("inventory")
    managed = ("ue-", "db-")
    rules = tuple(replace(r, except_from=()) if r.id.startswith("ue-internal-")
                  and set(r.except_from) <= set(r.from_globs) else r
                  for r in config.layer_rules if r.id.startswith(managed))
    if rules != proposal.rules or len(config.layer_rules) > 256:
        drift.add("rules")
    cfg = config.cpp
    if not cfg:
        return tuple(sorted(drift | {"missing-cpp"}))
    profiles = tuple(s for s in cfg.search if s.id.startswith(managed))
    expected = replace(cfg, search=profiles, generated_headers=(), external_headers=())
    if len(cfg.search) > 256 or expected != proposal.cpp:
        drift.add("profiles-or-headers")
    seeds = {p for p in snapshot.all_repo_paths if cpp._suffix(p) in cpp.CPP_SEEDS}
    probes = cpp._Probes(cpp._ClosureSink())
    sources = {s for r in rules for s in r.from_globs + r.except_from}
    sources.update(s for profile in profiles for s in profile.from_globs)
    targets = {s for r in rules for s in r.to_globs}
    if probes.unmatched(sources, seeds) or probes.unmatched(targets, snapshot.all_repo_paths):
        drift.add("dead-selector")
    modules = {path.dirname(p) for _, _, p, _ in proposal.inventory if p}
    headers = set()
    selectors = tuple(sorted(sources))
    manual = tuple(s for profile in cfg.search if profile not in profiles for s in profile.from_globs)
    grants = any(r.except_from for r in config.layer_rules if r.id.startswith("ue-internal-"))
    active = probes.source_plan(r for r in config.layer_rules if "cpp" in r.langs)
    for p in sorted(seeds):
        module = any(a in modules for a in _parents(p))
        if grants and module and p not in snapshot.eligible_paths and not any(active(p)):
            drift.add("hidden-seed")
        if module and cpp._suffix(p) in cpp._HEADERS:
            headers.add(path.basename(p))
        if manual and probes.matches(p, manual) and (module or probes.matches(p, selectors)):
            drift.add("manual-profile-overlap")
    additions = cfg.generated_headers + cfg.external_headers
    if any(n in headers or matches_any_glob(n, proposal.cpp.internal_headers) for n in additions):
        drift.add("header-overlap")
    if any(probes.matches(name, additions) for name in proposal._required_unknowns):
        drift.add("reclassified-unknown")
    return tuple(sorted(drift))
