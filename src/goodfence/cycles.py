"""Tarjan strongly connected component (SCC) detector and monotonic acyclic ratchet."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from goodfence.model import CycleSummary, Finding, GraphBuilder, PackageGraph, ScanSnapshot

BASELINE_REL = ".goodfence/baseline.toml"


def compute_sccs(graph: PackageGraph) -> CycleSummary:
    """Runs iterative Tarjan SCC over `graph` and returns deterministic cycle summaries."""
    work: list[tuple[str, Iterator[str]]] = []
    stack: list[str] = []
    on_stack: set[str] = set()
    index: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    sccs: list[tuple[str, ...]] = []

    def discover(v: str) -> None:
        index[v] = lowlink[v] = len(index)
        stack.append(v)
        on_stack.add(v)
        work.append((v, iter(graph.edges.get(v, ()))))

    for node in sorted(graph.nodes):
        if node in index:
            continue
        discover(node)
        while work:
            v, neighbors = work[-1]
            w = next(neighbors, None)
            if w is not None:
                if w not in index:
                    discover(w)
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], index[w])
                continue

            work.pop()
            if work:
                parent, _ = work[-1]
                lowlink[parent] = min(lowlink[parent], lowlink[v])
            if lowlink[v] == index[v]:
                comp: list[str] = []
                while True:
                    member = stack.pop()
                    on_stack.remove(member)
                    comp.append(member)
                    if member == v:
                        break
                if len(comp) > 1:
                    sccs.append(tuple(sorted(comp)))

    sccs.sort()
    sites: dict[str, tuple[str, int]] = {}
    for comp in sccs:
        members = set(comp)
        for mod in comp:
            inside = [at for dst in graph.edges.get(mod, ()) if dst in members and (at := graph.edge_sites.get((mod, dst)))]
            if inside:
                sites[mod] = min(inside)
    in_cyc = {m for comp in sccs for m in comp}
    known = set(graph.nodes)
    return CycleSummary(
        package=graph.package,
        modules=len(known),
        in_cycle=len(in_cyc),
        acyclic=tuple(sorted(known - in_cyc)),
        cyclic=tuple(sorted(in_cyc)),
        sccs=tuple(sccs),
        lang=graph.lang,
        unresolved_edges=graph.unresolved_edges,
        sites=sites,
    )


def compute_all_cycles(graphs: dict[str, PackageGraph]) -> dict[str, CycleSummary]:
    """Computes Tarjan SCC summaries for all scanned packages."""
    return {pkg: compute_sccs(g) for pkg, g in sorted(graphs.items())}


def format_scc(comp: tuple[str, ...]) -> str:
    """Formats a Tarjan SCC as an honest sorted module set without fabricating directed edges."""
    return f"{{{', '.join(comp)}}} ({len(comp)} modules)"


def evaluate_scan_warnings(snap: ScanSnapshot) -> list[Finding]:
    """Reports parse omissions and cross-shard cycles from supporting frontends."""
    findings: list[Finding] = []
    for package, paths in sorted(snap.parse_skipped.items()):
        for rel in sorted(set(paths)):
            findings.append(Finding(
                "WARN", "goodfence-parse-skipped", rel, 1, package, "parseable source", "parsing skipped",
                "clone and cycle analysis may be incomplete for this package",
            ))
    builders: dict[str, GraphBuilder] = {}
    for pkg, edges in sorted(snap.cross_shard_edges.items()):
        lang = pkg.partition(":")[0]
        builder = builders.setdefault(lang, GraphBuilder(lang))
        sites = snap.graphs[pkg].cross_shard_sites if pkg in snap.graphs else {}
        for source, destination in sorted(set(edges)):
            builder.add_node(lang, source)
            builder.add_node(lang, destination)
            builder.add_edge(lang, source, destination, at=sites.get((source, destination)))
    for lang, builder in sorted(builders.items()):
        for graph in builder.build().values():
            summary = compute_sccs(graph)
            for component in summary.sccs:
                symbol = f"{lang}::{component[0]}"
                findings.append(Finding(
                    "WARN", "goodfence-cycle-cross-shard", *summary.sites.get(component[0], (".", 1)), symbol,
                    "acyclic across shards", format_scc(component),
                    "circular dependency across scan shards",
                    anchor=f".\x00{symbol}\x00acyclic across shards",  # the pre-location fallback anchor, frozen
                ))
    return findings


def _cycle_label_for_mod(summary: CycleSummary, mod: str) -> str:
    for comp in summary.sccs:
        if mod in comp:
            return format_scc(comp)
    return mod


def evaluate_cycles(
    head_cycles: dict[str, CycleSummary],
    head_bl_cycles: dict[str, dict[str, Any]],
    *,
    base_bl_cycles: dict[str, dict[str, Any]] | None = None,
    gate_langs: tuple[str, ...] | frozenset[str] | None = None,
) -> list[Finding]:
    """Enforces that no baseline-acyclic module enters a cycle (`goodfence-cycle-new`).

    Languages outside `gate_langs` are report-only (`WARN` / `goodfence-cycle-report`).
    """
    findings: list[Finding] = []
    bb_cyc = base_bl_cycles or {}
    gated = frozenset(gate_langs) if gate_langs is not None else None

    def _is_gated(summary: CycleSummary) -> bool:
        if gated is None:
            return True
        lang_key = summary.lang or summary.package.split(":", 1)[0]
        return lang_key in gated

    if base_bl_cycles is not None:
        for pkg in sorted(bb_cyc):
            if pkg in head_cycles and pkg not in head_bl_cycles:
                findings.append(
                    Finding(
                        "HARD FAIL",
                        "goodfence-baseline-invalid",
                        BASELINE_REL,
                        1,
                        f"cycles.{pkg}",
                        "present in base baseline",
                        "dropped from head baseline",
                        anchor=f"cycles.{pkg}\x00dropped",
                    )
                )
            elif pkg in head_cycles and pkg in head_bl_cycles:
                cur_all = set(head_cycles[pkg].acyclic) | set(head_cycles[pkg].cyclic)
                base_ac = set(bb_cyc[pkg].get("acyclic", ()))
                head_ac = set(head_bl_cycles[pkg].get("acyclic", ()))
                if int(head_bl_cycles[pkg].get("in_cycle", 0)) > int(bb_cyc[pkg].get("in_cycle", 0)):
                    findings.append(
                        Finding(
                            "HARD FAIL",
                            "goodfence-baseline-invalid",
                            BASELINE_REL,
                            1,
                            f"cycles.{pkg}",
                            f"in_cycle <= {bb_cyc[pkg]['in_cycle']}",
                            f"in_cycle = {head_bl_cycles[pkg]['in_cycle']}",
                            "head baseline raised in_cycle cap above base baseline",
                            anchor=f"cycles.{pkg}\x00in_cycle",
                        )
                    )
                for mod in sorted((base_ac & cur_all) - head_ac):
                    findings.append(
                        Finding(
                            "HARD FAIL",
                            "goodfence-baseline-invalid",
                            BASELINE_REL,
                            1,
                            f"{pkg}::{mod}",
                            "protected acyclic in base",
                            "dropped from head baseline",
                            anchor=f"{pkg}::{mod}",
                        )
                    )
                base_cyc = bb_cyc[pkg].get("cyclic")
                head_cyc = head_bl_cycles[pkg].get("cyclic")
                if base_cyc is not None:
                    if head_cyc is None and head_bl_cycles[pkg].get("in_cycle", 0) > 0:
                        findings.append(
                            Finding(
                                "HARD FAIL",
                                "goodfence-baseline-invalid",
                                BASELINE_REL,
                                1,
                                f"cycles.{pkg}",
                                "baseline cyclic allowlist",
                                "dropped cyclic allowlist from head baseline",
                                anchor=f"cycles.{pkg}\x00cyclic_allowlist",
                            )
                        )
                    elif head_cyc is not None:
                        for mod in sorted(set(head_cyc) - set(base_cyc)):
                            findings.append(
                                Finding(
                                    "HARD FAIL",
                                    "goodfence-baseline-invalid",
                                    BASELINE_REL,
                                    1,
                                    f"{pkg}::{mod}",
                                    "not in base cyclic set",
                                    "added to head baseline cyclic allowlist",
                                    anchor=f"{pkg}::{mod}",
                                )
                            )

    for pkg, summary in sorted(head_cycles.items()):
        cur_cyc = set(summary.cyclic)
        is_gated = _is_gated(summary)
        sev = "HARD FAIL" if is_gated else "WARN"
        rule = "goodfence-cycle-new" if is_gated else "goodfence-cycle-report"
        protected: set[str] = set()
        if isinstance(head_bl_cycles.get(pkg), dict):
            protected.update(head_bl_cycles[pkg].get("acyclic", ()))
        if isinstance(bb_cyc.get(pkg), dict):
            protected.update(bb_cyc[pkg].get("acyclic", ()))

        if pkg not in head_bl_cycles and pkg not in bb_cyc:
            for comp in summary.sccs:
                cycle_str = format_scc(comp)
                findings.append(
                    Finding(
                        sev,
                        rule,
                        *summary.sites.get(comp[0], (BASELINE_REL, 1)),
                        f"{pkg}::{comp[0]}",
                        "acyclic",
                        f"in cycle ({cycle_str})",
                        f"new package introduces circular import/dependency: {cycle_str}",
                        anchor=f"{pkg}::{comp[0]}",
                    )
                )
            continue

        flagged_mods = protected & cur_cyc
        for mod in sorted(flagged_mods):
            cycle_str = _cycle_label_for_mod(summary, mod)
            findings.append(
                Finding(
                    sev,
                    rule,
                    *summary.sites.get(mod, (BASELINE_REL, 1)),
                    f"{pkg}::{mod}",
                    "acyclic",
                    f"in cycle ({cycle_str})",
                    f"previously acyclic module entered cycle: {cycle_str}",
                    anchor=f"{pkg}::{mod}",
                )
            )

        h_ent = head_bl_cycles.get(pkg) if isinstance(head_bl_cycles.get(pkg), dict) else None
        b_ent = bb_cyc.get(pkg) if isinstance(bb_cyc.get(pkg), dict) else None
        caps = [e["in_cycle"] for e in (h_ent, b_ent) if e is not None and "in_cycle" in e]
        cap = min(caps) if caps else 0

        allowed_sets = [set(e["cyclic"]) for e in (h_ent, b_ent) if e is not None and "cyclic" in e]
        allowed_cyc: set[str] | None = set.intersection(*allowed_sets) if allowed_sets else None

        unflagged_cyc = cur_cyc - flagged_mods
        disallowed_cyc = (unflagged_cyc - allowed_cyc) if allowed_cyc is not None else set()
        over_cap = len(cur_cyc) > cap and bool(unflagged_cyc)
        if disallowed_cyc or over_cap:
            report_set = disallowed_cyc or unflagged_cyc
            for comp in summary.sccs:
                comp_bad = sorted(set(comp) & report_set)
                if not comp_bad:
                    continue
                cycle_str = format_scc(comp)
                findings.append(
                    Finding(
                        sev,
                        rule,
                        *summary.sites.get(comp_bad[0], (BASELINE_REL, 1)),
                        f"{pkg}::{comp_bad[0]}",
                        "baseline cyclic set only" if disallowed_cyc else f"in_cycle <= {cap}",
                        f"in cycle ({cycle_str}) [in_cycle={len(cur_cyc)}]",
                        (
                            f"new cyclic module(s) outside baseline cyclic set ({', '.join(comp_bad)}): {cycle_str}"
                            if disallowed_cyc
                            else f"newly cyclic modules exceed baseline in_cycle cap ({len(cur_cyc)} > {cap}): {cycle_str}"
                        ),
                        anchor=f"{pkg}::{comp_bad[0]}",
                    )
                )

    return findings
