"""Shared immutable data structures for goodfence analysis and ratchets."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
import json
from types import MappingProxyType
from typing import NamedTuple, Protocol


def utc_today() -> date:
    """The day on which a waiver is judged. It is the same on every machine and in the native program."""
    return datetime.now(timezone.utc).date()


@dataclass(frozen=True, slots=True)
class StatementFact:
    key8: bytes
    token_count: int
    norm_tokens: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FunctionFact:
    """The suffix includes the leading :: and any duplicate numbering."""

    id_suffix: str
    line: int
    body_tokens: int
    statements: tuple[StatementFact, ...]


@dataclass(frozen=True, slots=True)
class SuppressionFact:
    line: int
    kind: str
    lint: str


@dataclass(frozen=True, slots=True)
class ErrorFact:
    cause: str
    line_or_none: int | None


@dataclass(frozen=True, slots=True)
class PyInitState:
    """Portable initializer bindings, independent of native parse success."""

    kind: str
    names: tuple[str, ...] = ()


PY_INIT_NA = PyInitState("na", ())
PY_INIT_UNKNOWN = PyInitState("unknown", ())


def py_init_known(names: Iterable[str]) -> PyInitState:
    return PyInitState("known", tuple(sorted(set(names))))


class RustTokenFact(NamedTuple):
    kind: str
    raw: str
    line: int
    start: int


CPP_OP_EXPORTED = 1 << 0
CPP_OP_COMPUTED = 1 << 1
CPP_OP_CONDITIONAL = 1 << 2
CPP_OP_TRIGRAPH_UNCERTAIN = 1 << 3


@dataclass(frozen=True, slots=True)
class CppLayerOp:
    """A preprocessing site with a physical line and normalized code-point offset."""

    form: str
    line: int
    offset: int
    delimiter: str
    operand: str
    literal_or_none: str | None
    flags: int


@dataclass(frozen=True, slots=True)
class JsSiteFact:
    line: int
    offset: int
    form: str
    literal_or_none: str | None
    operand: str
    provenance: str
    uncertain: bool


@dataclass(frozen=True, slots=True)
class BlobOpFact:
    """Tagged declaration or dependency request before snapshot resolution."""

    tag: str
    args: tuple[object, ...]

    def __post_init__(self) -> None:
        if type(self.tag) is not str or type(self.args) is not tuple:
            raise TypeError("expected a string tag and tuple of arguments")
        for arg in self.args:
            for value in arg if type(arg) is tuple else (arg,):
                if value is not None and type(value) not in (str, int, bool):
                    raise TypeError("expected scalar arguments or flat tuples of scalars")


@dataclass(frozen=True, slots=True)
class BlobFacts:
    """Path-independent extraction results in frontend order for cold and cached replay."""

    token_count: int
    macro_count: int
    parse_skipped: bool
    functions: tuple[FunctionFact, ...]
    suppressions: tuple[SuppressionFact, ...]
    declarations: tuple[BlobOpFact, ...]
    graph_ops: tuple[BlobOpFact, ...]
    layer_ops: tuple[CppLayerOp | JsSiteFact | BlobOpFact, ...]
    errors: tuple[ErrorFact, ...]
    py_init_state: PyInitState = PY_INIT_NA
    rust_tokens: tuple[RustTokenFact, ...] = ()
    rust_layer_tokens: tuple[RustTokenFact, ...] | None = None

    def validate_engine_positions(self, text: str | None) -> None:
        """Check source order and LF coordinates separately in each portable stream."""
        for stream in (self.declarations, self.layer_ops):
            line, start = 1, 0
            for op in stream:
                if not isinstance(op, BlobOpFact) or not op.tag.startswith(
                    ("wg-", "wesl-", "oil-", "hlsl-", "gd-", "cs-")
                ) or op.tag == "cs-namespace":
                    continue
                number, offset = op.args[:2]
                if type(number) is not int or type(offset) is not int or offset < start or number < line:
                    raise ValueError("invalid engine operation order")
                if text is not None and (
                    offset >= len(text) or number != line + text.count("\n", start, offset)
                ):
                    raise ValueError("invalid engine operation position")
                line, start = number, offset


Facts = Mapping[str, BlobFacts]
Ops = tuple[tuple[BlobOpFact, ...], tuple[BlobOpFact, ...], tuple[ErrorFact, ...]]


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
    line: int = 1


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
    site: tuple[str, int] | None = field(default=None, compare=False)  # live scans only: members[0]'s declaration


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
    # First `(repo-relative file, line)` that creates each edge; keys mirror `edges` / `cross_shard_edges`.
    edge_sites: dict[tuple[str, str], tuple[str, int]] = field(default_factory=dict)
    cross_shard_sites: dict[tuple[str, str], tuple[str, int]] = field(default_factory=dict)


ScannerResult = tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]


class GraphBuilder:
    """Accumulates per-package module nodes, directed edges, and unresolved counts into `PackageGraph`s."""

    def __init__(self, lang: str) -> None:
        self._lang = lang
        self._nodes: dict[str, set[str]] = defaultdict(set)
        self._edges: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        self._unresolved: dict[str, int] = defaultdict(int)
        self._parse_skipped: dict[str, set[str]] = defaultdict(set)
        self._cross_shard_edges: dict[str, set[tuple[str, str]]] = defaultdict(set)
        self._edge_sites: dict[str, dict[tuple[str, str], tuple[str, int]]] = defaultdict(dict)
        self._cross_shard_sites: dict[str, dict[tuple[str, str], tuple[str, int]]] = defaultdict(dict)

    def add_node(self, pkg: str, node: str) -> None:
        self._nodes[pkg].add(node)

    def add_edge(
        self, pkg: str, src: str, dst: str, *, dst_pkg: str | None = None, at: tuple[str, int] | None = None,
    ) -> None:
        if dst_pkg is not None and dst_pkg != pkg:
            edge, sites = (pkg, dst_pkg), self._cross_shard_sites[pkg]
            self._cross_shard_edges[pkg].add(edge)
        elif dst != src:
            edge, sites = (src, dst), self._edge_sites[pkg]
            self._edges[pkg][src].add(dst)
        else:
            return
        if at is not None:
            sites[edge] = min(at, sites.get(edge, at))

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
                edge_sites=dict(self._edge_sites.get(pkg, ())),
                cross_shard_sites=dict(self._cross_shard_sites.get(pkg, ())),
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
    # Cyclic module -> first import site that keeps it inside its SCC.
    sites: dict[str, tuple[str, int]] = field(default_factory=dict)


# The unit of a clone token number: `goodfence/1` weighs a Python statement in AST events, `goodfence/2` in lexemes.
DETECTOR_VERSION = "goodfence/2"
LEGACY_DETECTOR = "goodfence/1"

SITED_RULES: frozenset[str] = frozenset(
    {
        "goodfence-cycle-new", "goodfence-cycle-report", "goodfence-cycle-cross-shard", "goodfence-suppression-grown",
        "goodfence-layer-forbidden", "goodfence-layer-unresolved",
    }
)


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


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    # Policy evaluations of the same violation can pick different sites. Prefer the lowest source site.
    best: dict[tuple[object, ...], tuple[tuple[bool, str, int], Finding]] = {}
    for f in findings:
        site = () if f.rule in SITED_RULES else (f.file, f.line)
        key = (f.severity, f.rule, *site, f.symbol, f.expected, f.actual, f.anchor)
        rank = (f.file in (".goodfence/baseline.toml", ".") and f.line == 1, f.file, f.line)
        cur = best.get(key)
        if cur is None or rank < cur[0]:
            best[key] = (rank, f)
    return sorted((f for _, f in best.values()), key=lambda f: f.sort_key())


@dataclass(frozen=True, slots=True)
class LayerRule:
    """A directed dependency boundary scoped by language and importer path."""

    id: str
    langs: tuple[str, ...]
    from_globs: tuple[str, ...]
    to_globs: tuple[str, ...]
    to_external: tuple[str, ...]
    except_from: tuple[str, ...]
    dev: bool
    reason: str
    waivable: bool = False
    from_role: str | None = field(default=None, kw_only=True)
    to_role: str | None = field(default=None, kw_only=True)


@dataclass(frozen=True, slots=True, order=True)
class LayerKey:
    """Durable identity of one measured dependency edge."""

    rule: str
    lang: str
    source: str
    kind: str  # "path" | "external" | "unresolved"
    target: str

    def as_tuple(self) -> tuple[str, str, str, str, str]:
        return self.rule, self.lang, self.source, self.kind, self.target

    def canonical_json(self) -> str:
        return json.dumps(self.as_tuple(), ensure_ascii=True, separators=(",", ":"))


@dataclass(frozen=True, slots=True)
class LayerSite:
    """Physical site with a one-based line and a zero-based normalized code-point offset."""

    file: str
    line: int
    offset: int
    form: str
    provenance: str

    @property
    def site_key(self) -> tuple[str, int, str]:
        return self.file, self.offset, self.form


@dataclass(frozen=True, slots=True)
class LayerCandidate:
    """One possible dependency endpoint and its resolved owner."""

    kind: str  # "path" | "external" | "unresolved"
    target: str
    owner_kind: str  # e.g. "path", "external", "excluded_path", "unresolved"
    owner: str


@dataclass(frozen=True, slots=True)
class LayerRef:
    """One physical dependency reference and its candidate endpoints."""

    lang: str
    source: str
    site: LayerSite
    raw_operand: str
    candidates: tuple[LayerCandidate, ...]
    is_dev: bool = False
    is_build: bool = False
    target_scope: str = ""
    cpp_context: tuple[str, int | None] | None = field(default=None, kw_only=True, compare=False)
    editor_guard: bool = field(default=False, kw_only=True)


@dataclass(frozen=True, slots=True)
class Roles:
    source: frozenset[str]
    destination: frozenset[str]


@dataclass(frozen=True, slots=True)
class UnityIndex:
    owners: Mapping[str, str]
    roles: Mapping[str, Roles]
    names: Mapping[str, str]
    guids: Mapping[str, str]
    refs: tuple[LayerRef, ...]
    notices: tuple[str, ...]

    def __post_init__(self) -> None:
        for name in ("owners", "roles", "names", "guids"):
            object.__setattr__(self, name, MappingProxyType(dict(getattr(self, name))))
        object.__setattr__(self, "refs", tuple(self.refs))
        object.__setattr__(self, "notices", tuple(self.notices))


@dataclass(frozen=True, slots=True)
class LayerInputError:
    """A required input that could not be measured reliably."""

    rule_id: str
    lang: str
    input_path: str
    cause: str
    line: int | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class LayerEdgeRecord:
    key: LayerKey
    sites: tuple[LayerSite, ...]
    evidence: str = ""


@dataclass(frozen=True, slots=True)
class LayerRuleReport:
    id: str
    source_count: int
    reference_count: int
    unresolved_reference_count: int
    owners_seen: tuple[tuple[str, str], ...]
    unmatched_selectors: tuple[str, ...]
    excluded_owners: tuple[str, ...]
    uncovered_files: tuple[str, ...]
    edges: tuple[LayerEdgeRecord, ...]


@dataclass(frozen=True, slots=True)
class LayerMeasurement:
    status: str  # "complete" | "partial" | "invalid"
    omitted_rules: tuple[str, ...]
    edges: frozenset[LayerKey]
    edge_records: dict[LayerKey, LayerEdgeRecord]
    input_errors: tuple[LayerInputError, ...]
    rule_reports: tuple[LayerRuleReport, ...]
    active_rules: tuple[LayerRule, ...]
    notices: tuple[str, ...] = ()


class LayerSink(Protocol):
    """Collect dependency facts while the registry scans a snapshot."""

    def bind_roles(self, roles: Mapping[str, Roles]) -> None: ...
    def record(self, ref: LayerRef) -> None: ...
    def record_error(self, err: LayerInputError) -> None: ...
    def note_source(self, lang: str, path: str) -> None: ...
    def note_notice(self, notice: str) -> None: ...
    def note_owner(self, lang: str, owner_kind: str, owner: str) -> None: ...
    def finish(self) -> LayerMeasurement: ...


@dataclass(frozen=True, slots=True)
class ManifestIndex:
    """Resolution metadata and read accounting for a single snapshot."""

    rust_packages: Mapping[str, Mapping[str, object]]  # Cargo.toml path -> package metadata
    python_roots: tuple[str, ...]  # Repository-relative import roots
    jsts_workspaces: Mapping[str, tuple[str, ...]]  # Package name -> candidate directories
    jsts_tsconfigs: Mapping[str, Mapping[str, object]]  # tsconfig/jsconfig path -> effective settings
    input_errors: tuple[LayerInputError, ...]
    file_reads: Mapping[str, int]  # Repository-relative input path -> bytes read

    def __post_init__(self) -> None:
        object.__setattr__(self, "rust_packages", MappingProxyType({
            path: MappingProxyType(dict(package)) for path, package in self.rust_packages.items()
        }))
        object.__setattr__(self, "jsts_workspaces", MappingProxyType(dict(self.jsts_workspaces)))
        object.__setattr__(self, "jsts_tsconfigs", MappingProxyType({
            path: MappingProxyType(dict(settings)) for path, settings in self.jsts_tsconfigs.items()
        }))
        object.__setattr__(self, "file_reads", MappingProxyType(dict(self.file_reads)))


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
    layers: LayerMeasurement | None = None
