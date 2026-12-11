"""Shared immutable data structures for goodfence analysis and ratchets."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field


@dataclass(frozen=True)
class NormStmt:
    """Normalized statement fingerprint used for evasion-resistant clone matching."""

    key: bytes
    token_count: int
    norm_tokens: tuple[str, ...]


@dataclass(frozen=True)
class FuncInfo:
    """One extracted production function or method body."""

    fn_id: str
    rel_path: str
    lang: str
    body_tokens: int
    stmts: tuple[NormStmt, ...]


@dataclass(frozen=True)
class SuppressionHit:
    """One lint suppression directive in production code."""

    rel_path: str
    package: str
    lang: str
    line: int
    kind: str
    lint: str


@dataclass(frozen=True)
class CloneFamily:
    """A cluster of functions sharing redundant normalized statements."""

    id: str
    tokens: int
    members: tuple[str, ...]


@dataclass(frozen=True)
class PackageGraph:
    """Directed module dependency graph for one package or language root."""

    package: str
    lang: str
    nodes: tuple[str, ...]
    edges: dict[str, tuple[str, ...]]
    unresolved_edges: int = 0
    parse_skipped: tuple[str, ...] = ()
    cross_shard_edges: tuple[tuple[str, str], ...] = ()


class GraphBuilder:
    """Accumulates per-package module nodes, directed edges, and unresolved counts into `PackageGraph`s."""

    def __init__(self, lang: str) -> None:
        self._lang = lang
        self._nodes: dict[str, set[str]] = defaultdict(set)
        self._edges: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        self._unresolved: dict[str, int] = defaultdict(int)
        self._parse_skipped: dict[str, set[str]] = defaultdict(set)
        self._cross_shard_edges: dict[str, set[tuple[str, str]]] = defaultdict(set)

    def add_node(self, pkg: str, node: str) -> None:
        self._nodes[pkg].add(node)

    def add_edge(self, pkg: str, src: str, dst: str, *, dst_pkg: str | None = None) -> None:
        if dst_pkg is not None and dst_pkg != pkg:
            self._cross_shard_edges[pkg].add((pkg, dst_pkg))
        elif dst != src:
            self._edges[pkg][src].add(dst)

    def add_parse_skipped(self, pkg: str, rel: str) -> None:
        self._parse_skipped[pkg].add(rel)

    def add_unresolved(self, pkg: str, count: int = 1) -> None:
        self._unresolved[pkg] += count

    def nodes_of(self, pkg: str) -> set[str]:
        return self._nodes[pkg]

    def build(self) -> dict[str, PackageGraph]:
        return {
            pkg: PackageGraph(
                package=pkg,
                lang=self._lang,
                nodes=(sorted_nodes := tuple(sorted(nodes))),
                edges={n: tuple(sorted(self._edges[pkg].get(n, set()))) for n in sorted_nodes},
                unresolved_edges=self._unresolved.get(pkg, 0),
                parse_skipped=tuple(sorted(self._parse_skipped.get(pkg, ()))),
                cross_shard_edges=tuple(sorted(self._cross_shard_edges.get(pkg, ()))),
            )
            for pkg, nodes in sorted(self._nodes.items())
        }


@dataclass(frozen=True)
class CycleSummary:
    """Tarjan SCC summary for one package."""

    package: str
    modules: int
    in_cycle: int
    acyclic: tuple[str, ...]
    cyclic: tuple[str, ...]
    sccs: tuple[tuple[str, ...], ...]
    lang: str = ""
    unresolved_edges: int = 0


@dataclass(frozen=True)
class Finding:
    """A single ratchet finding (hard_fail or warn)."""

    severity: str  # "HARD FAIL" | "WARN"
    rule: str
    file: str
    line: int
    symbol: str
    expected: str
    actual: str
    detail: str = ""
    anchor: str = ""

    def sort_key(self) -> tuple[int, str, str, int, str, str]:
        sev_rank = 0 if self.severity == "HARD FAIL" else 1
        return (sev_rank, self.rule, self.file, self.line, self.symbol, self.anchor)

    def to_dict(self) -> dict[str, object]:
        return {
            "severity": self.severity,
            "rule": self.rule,
            "file": self.file,
            "line": self.line,
            "symbol": self.symbol,
            "expected": self.expected,
            "actual": self.actual,
            "detail": self.detail,
        }


@dataclass
class ScanSnapshot:
    """Aggregated polyglot scan output across a repository snapshot."""

    files_by_lang: dict[str, dict[str, str]] = field(default_factory=dict)
    functions: list[FuncInfo] = field(default_factory=list)
    file_token_counts: dict[str, int] = field(default_factory=dict)
    file_macro_counts: dict[str, int] = field(default_factory=dict)
    file_line_counts: dict[str, int] = field(default_factory=dict)
    graphs: dict[str, PackageGraph] = field(default_factory=dict)
    suppressions: list[SuppressionHit] = field(default_factory=list)
    suppression_counts: dict[str, int] = field(default_factory=dict)
    parse_skipped: dict[str, list[str]] = field(default_factory=dict)
    cross_shard_edges: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
