"""Polyglot module-cycle Tarjan SCC and lint-suppression ratchet tests across all 7 languages."""

from __future__ import annotations

import ast
import gc
import tempfile
from pathlib import Path
from time import process_time

import pytest

from goodfence import config
from goodfence.baseline import BASELINE_REL, WAIVERS_REL, format_baseline_toml
from goodfence.cli import main as cli_main
from goodfence.config import matches_any_glob
from goodfence.cycles import compute_all_cycles, compute_sccs, evaluate_cycles
from goodfence.git_io import walk_tree_files
from goodfence.langs.registry import LANG_REGISTRY, resolve_langs, scan_files, scan_repository
from goodfence.langs.python import scan_python
from goodfence.model import GraphBuilder, PackageGraph, ScanSnapshot, SuppressionHit
from goodfence.policy_rename import _remap_suppression_caps
from goodfence.ratchet import scan_diff_test_skips
from goodfence.suppressions import evaluate_suppressions
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_check_json

CYCLE_CASES = [
    (
        "rust",
        {
            "crates/demo/src/lib.rs": "pub mod a;\npub mod b;\n",
            "crates/demo/src/a.rs": "use crate::b;\npub fn fa() { b::fb(); }\n",
            "crates/demo/src/b.rs": "pub fn fb() {}\n",
        },
        "crates/demo/src/b.rs",
        "use crate::a;\npub fn fb() { a::fa(); }\n",
    ),
    (
        "python",
        {
            "mypkg/__init__.py": "",
            "mypkg/alpha.py": "from mypkg import beta\ndef f(): return beta.g()\n",
            "mypkg/beta.py": "def g(): return 1\n",
        },
        "mypkg/beta.py",
        "from mypkg import alpha\ndef g(): return alpha.f()\n",
    ),
    (
        "cpp",
        {
            "src/a.hpp": '#pragma once\n#include "b.hpp"\nint fa();\n',
            "src/b.hpp": "#pragma once\nint fb();\n",
        },
        "src/b.hpp",
        '#pragma once\n#include "a.hpp"\nint fb();\n',
    ),
    (
        "csharp",
        {
            "Svc/Alpha.cs": "using Svc.Beta;\nnamespace Svc.Alpha { public class A {} }\n",
            "Svc/Beta.cs": "namespace Svc.Beta { public class B {} }\n",
        },
        "Svc/Beta.cs",
        "using Svc.Alpha;\nnamespace Svc.Beta { public class B {} }\n",
    ),
    (
        "jsts",
        {
            "src/a.ts": "import { b } from './b';\nexport const a = () => b();\n",
            "src/b.ts": "export const b = () => 1;\n",
        },
        "src/b.ts",
        "import { a } from './a';\nexport const b = () => a();\n",
    ),
    (
        "swift",
        {
            "Sources/ModA/A.swift": "import ModB\nfunc fa() {}\n",
            "Sources/ModB/B.swift": "func fb() {}\n",
        },
        "Sources/ModB/B.swift",
        "import ModA\nfunc fb() {}\n",
    ),
    (
        "kotlin",
        {
            "app/A.kt": "package app.alpha\nimport app.beta.fb\nfun fa() { fb() }\n",
            "app/B.kt": "package app.beta\nfun fb() {}\n",
        },
        "app/B.kt",
        "package app.beta\nimport app.alpha.fa\nfun fb() { fa() }\n",
    ),
]


GATED_CYCLE_LANGS = {"rust", "python", "jsts"}


@pytest.mark.parametrize(("lang", "initial_files", "mut_file", "mut_content", "modules"), [
    (*CYCLE_CASES[0], ("a", "b")),
    (*CYCLE_CASES[1], ("mypkg.alpha", "mypkg.beta")),
    (*CYCLE_CASES[2], ("src/a.hpp", "src/b.hpp")),
    (*CYCLE_CASES[3], ("Svc.Alpha", "Svc.Beta")),
    (*CYCLE_CASES[4], ("src/a.ts", "src/b.ts")),
    (*CYCLE_CASES[5], ("ModA", "ModB")),
    (*CYCLE_CASES[6], ("app.alpha", "app.beta")),
])
def test_cycle_edge_sites_and_findings(lang, initial_files, mut_file, mut_content, modules) -> None:
    first, second = modules
    first_file = min(rel for rel in initial_files if Path(rel).name not in ("__init__.py", "lib.rs"))
    files = {**initial_files, first_file: "\n\n" + initial_files[first_file], mut_file: "\n\n\n" + mut_content}
    first_line = 4 if lang in ("cpp", "kotlin") else 3
    second_line = first_line + 1
    if lang in ("swift", "kotlin"):
        directive = files[first_file].splitlines()[first_line - 1]
        files[first_file] += f"\n{directive}\n"
    snapshot = scan_files(files)
    graph, = snapshot.graphs.values()
    expected = {(first, second): (first_file, first_line), (second, first): (mut_file, second_line)}
    if lang == "python":
        expected[first, "mypkg"] = (first_file, first_line)
        expected[second, "mypkg"] = (mut_file, second_line)
    assert graph.edge_sites == expected
    summary = compute_sccs(graph)
    assert summary.sites == {first: expected[first, second], second: expected[second, first]}
    baseline = {graph.package: {"in_cycle": 0, "acyclic": [first, second]}}
    for gate, rule in [((), "goodfence-cycle-report"), ((lang,), "goodfence-cycle-new")]:
        findings = evaluate_cycles({graph.package: summary}, baseline, gate_langs=gate)
        assert [(f.rule, f.file, f.line, f.symbol) for f in findings] == [
            (rule, first_file, first_line, f"{graph.package}::{first}"),
            (rule, mut_file, second_line, f"{graph.package}::{second}"),
        ]


def test_graph_build_copies_edge_sites() -> None:
    builder = GraphBuilder("python")
    builder.add_node("app", "a")
    builder.add_node("app", "b")
    builder.add_edge("app", "a", "b", at=("app/a.py", 9))
    builder.add_edge("app", "a", "c", dst_pkg="shared", at=("app/a.py", 8))
    first = builder.build()["app"]
    builder.add_edge("app", "a", "b", at=("app/a.py", 2))
    builder.add_edge("app", "a", "c", dst_pkg="shared", at=("app/a.py", 3))
    second = builder.build()["app"]
    assert first.edge_sites == {("a", "b"): ("app/a.py", 9)}
    assert first.cross_shard_sites == {("app", "shared"): ("app/a.py", 8)}
    assert second.edge_sites == {("a", "b"): ("app/a.py", 2)}
    assert second.cross_shard_sites == {("app", "shared"): ("app/a.py", 3)}


def test_large_scc_site_lookup() -> None:
    nodes = tuple(f"m{i:04d}" for i in range(8_000))
    ring = dict(zip(nodes, nodes[1:] + nodes[:1]))
    edges = {src: (dst,) for src, dst in ring.items()}
    sites = {(src, dst): (f"src/{src}.py", i) for i, (src, dst) in enumerate(ring.items(), 2)}
    edges[nodes[0]] += ("outside",)
    sites[nodes[0], "outside"] = ("earlier.py", 1)
    graph = PackageGraph("python:p", "python", (*nodes, "outside"), edges, edge_sites=sites)
    was_enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        start = process_time()
        summary = compute_sccs(graph)
        elapsed = process_time() - start
    finally:
        if was_enabled:
            gc.enable()
    assert summary.sccs == (nodes,)
    assert summary.sites == {src: sites[src, dst] for src, dst in ring.items()}
    assert elapsed < 0.080, f"SCC site lookup used {elapsed:.3f}s of CPU"


@pytest.mark.parametrize(("rel", "source", "lines"), [
    ("src/m.ts", "/*\n * eslint-disable-next-line\n */\n", [2]),
    ("src/m.ts", "/*\r\n * eslint-disable-next-line\r\n */\r\n", [2]),
    ("src/m.cpp", "/*\n * NOLINT(readability)\n */\n#if 1 /*\n * NOLINT(modernize)\n */\n#endif\n", [2, 5]),
    ("Sources/App/M.swift", "/*\n * swiftlint:disable force_cast\n */\n", [2]),
    ("src/lib.rs", "#[allow(\n dead_code,\n clippy::x\n)]\nfn f() {}\n", [2, 3]),
])
def test_suppression_hits_use_directive_lines(rel, source, lines) -> None:
    snapshot = scan_files({rel: source})
    assert [(h.rel_path, h.line) for h in snapshot.suppressions] == [(rel, line) for line in lines]
    row = (lines[-1], source.splitlines()[lines[-1] - 1])
    finding, = evaluate_suppressions(snapshot.suppression_counts, {}, hits=snapshot.suppressions, added_lines={rel: [row]})
    assert (finding.file, finding.line) == (rel, lines[-1])


@pytest.mark.parametrize("cap", range(4))
@pytest.mark.parametrize("has_added_hits", [False, True])
def test_suppression_site_selection(cap, has_added_hits) -> None:
    package = "python:app"
    sites = [("app/a.py", 2), ("app/a.py", 8), ("app/z.py", 1), ("app/z.py", 5)]
    hits = [SuppressionHit(path, package, "python", line, "noqa", "F401") for path, line in reversed(sites)]
    added = {"app/z.py": [(1, "# noqa")], "app/a.py": [(9, ""), (8, "# noqa")]} if has_added_hits else {}
    counts = {package: len(hits), "python:missing": 1}
    found, missing = evaluate_suppressions(counts, {package: cap}, hits=hits, added_lines=added)
    assert (found.file, found.line) == (sites[1] if has_added_hits else sites[cap])
    assert (missing.file, missing.line) == (BASELINE_REL, 1)


def test_large_suppression_hit_groups() -> None:
    counts, hits, added = {}, [], {}
    for i in range(800):
        pkg = f"python:p{i:03d}"
        path = f"p{i:03d}/src.py"
        counts[pkg] = 50
        hits.extend(SuppressionHit(path, pkg, "python", line, "noqa", "F401") for line in range(1, 51))
        added[path] = [(50, "# noqa: F401")]
    was_enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        start = process_time()
        findings = evaluate_suppressions(counts, {}, hits=hits, added_lines=added)
        elapsed = process_time() - start
    finally:
        if was_enabled:
            gc.enable()
    assert [(f.file, f.line) for f in findings] == [(path, 50) for path in added]
    assert elapsed < 0.250, f"Suppression site selection used {elapsed:.3f}s of CPU"


def test_cycle_waiver_matches_after_location_changes(tmp_path, capsys) -> None:
    first = "app/first.py"
    second = "app/second.py"
    git_init_and_commit(tmp_path, {BASELINE_REL: format_baseline_toml([], {}, {}), first: "", second: ""})
    (tmp_path / first).write_text("\nfrom app import second\n", encoding="utf-8")
    (tmp_path / second).write_text("\n\nfrom app import first\n", encoding="utf-8")
    rc, data = run_check_json(tmp_path, "--target", "HEAD", capsys=capsys)
    finding, = data["findings"]
    assert rc == 1
    assert (finding["rule"], finding["file"], finding["line"], finding["symbol"]) == (
        "goodfence-cycle-new", first, 2, "python:app::app.first",
    )

    (tmp_path / WAIVERS_REL).write_text(
        'schema = 1\n[[waiver]]\nid = "W-cycle"\nrule = "goodfence-cycle-new"\n'
        'symbol = "python:app::app.first"\nreason = "staged migration"\nexpires = "2099-01-01"\n',
        encoding="utf-8",
    )
    git_run(tmp_path, "add", "--", WAIVERS_REL)
    git_run(tmp_path, "commit", "-m", "Approve cycle waiver")
    rc, data = run_check_json(tmp_path, "--target", "HEAD", "--as-of", "2026-12-10", capsys=capsys)
    assert rc == 0
    assert data["findings"] == []
    waiver, = data["waived"]
    assert "W-cycle" in waiver


@pytest.mark.parametrize("opening, closing", [("{", "}"), ("(", ");"), ("[", "];")])
def test_rust_array_impl_and_macro_template(opening: str, closing: str) -> None:
    rel = "src/lib.rs"
    src = (
        f"macro_rules! mk {opening} () => {{ fn fake() {{}} }}; {closing}\n"
        "impl<T: Leaf, const N: usize> Leaf for [T; N] { fn put() {} }\n"
        "fn after() {}\n"
    )
    assert [f.fn_id for f in scan_files({rel: src}).functions] == [
        f"{rel}::impl:<T:Leaf,constN:usize>Leaffor[T;N]::put", f"{rel}::after",
    ]


def test_python_conditional_definitions_keep_runtime_scopes() -> None:
    rel = "pkg/platform.py"
    src = """\
if sys.platform == "linux":
    def plat_fn(): pass
if TYPE_CHECKING:
    def stub_only(): pass
else:
    def runtime(): pass
try:
    def primary(): pass
except ImportError:
    def fallback_fn(): pass
else:
    def loaded(): pass
finally:
    def cleanup(): pass
class Adapter:
    with context():
        if typing.TYPE_CHECKING:
            def method_stub(self): pass
        else:
            async def run(self):
                def nested(): pass
"""
    names = ("plat_fn", "runtime", "primary", "fallback_fn", "loaded", "cleanup", "Adapter::run")
    assert [f.fn_id for f in scan_files({rel: src}).functions] == [f"{rel}::{name}" for name in names]


def test_partial_moves_use_only_original_package_caps() -> None:
    apps, sdk, lib = "jsts:apps", "jsts:sdk", "jsts:lib"
    caps = {apps: 1, sdk: 0, lib: 2}
    moves = {"apps/a.ts": "sdk/a.ts", "sdk/b.ts": "lib/b.ts"}
    files = {"apps/a.ts": "// @ts-ignore\nx();\n// @ts-ignore\ny();\n", "sdk/b.ts": "// @ts-ignore\nz();\n"}
    remapped = _remap_suppression_caps(
        caps, moves, files, {"apps/a.ts": apps, "sdk/b.ts": sdk}, {"sdk/a.ts": sdk, "lib/b.ts": lib}, {},
    )
    assert remapped == {apps: 0, sdk: 1, lib: 2}


def test_partial_move_transfers_only_existing_file_suppressions(tmp_path: Path, capsys) -> None:
    old, new = "apps/move.ts", "sdk/move.ts"
    # Keep Git's rename similarity above 90% even after adding a directive.
    moved = "// @ts-ignore\n" + "".join(f"export const value{i} = {i};\n" for i in range(20))
    git_init_and_commit(tmp_path, {
        old: moved,
        "apps/keep.ts": "export const app = 1;\n",
        "sdk/keep.ts": "export const sdk = 2;\n",
    })
    assert cli_main(["init", "--root", str(tmp_path)]) == 0
    capsys.readouterr()
    git_commit_all(tmp_path, "baseline one suppression in apps")
    git_run(tmp_path, "checkout", "-b", "move")
    git_run(tmp_path, "mv", old, new)
    git_commit_all(tmp_path, "move suppressed file to sdk")
    rc, data = run_check_json(tmp_path, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1 and any(f["rule"] == "goodfence-suppression-grown" for f in data["findings"]), data

    from goodfence.policy import rekey_preview
    baseline = tmp_path / ".goodfence/baseline.toml"
    before = baseline.read_text(encoding="utf-8")
    assert '"jsts:apps" = 1' in before and '"jsts:sdk" = 0' in before
    baseline.write_bytes(rekey_preview(tmp_path, "main"))
    assert '"jsts:apps" = 0' in baseline.read_text() and '"jsts:sdk" = 1' in baseline.read_text()
    git_commit_all(tmp_path, "transfer one suppression in the baseline")
    rc, data = run_check_json(tmp_path, "--ci", "--target", "main", capsys=capsys)
    assert rc == 0, data

    (tmp_path / new).write_text(moved + "// @ts-ignore\nvalue20();\n", encoding="utf-8")
    git_commit_all(tmp_path, "add a second suppression to the moved file")
    rc, data = run_check_json(tmp_path, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1, data
    assert any(
        f["rule"] == "goodfence-suppression-grown" and f["symbol"] == "suppressions.jsts:sdk"
        and f["expected"] == "<= 1" and f["actual"] == "2" for f in data["findings"]
    ), data


@pytest.mark.parametrize("close_cycle", [False, True], ids=["chain", "cycle"])
def test_deep_import_graph(close_cycle: bool) -> None:
    nodes = tuple(f"pkg.m{i:04}" for i in range(1500))
    edges = {a: (b,) for a, b in zip(nodes, nodes[1:])}
    if close_cycle:
        edges[nodes[-1]] = (nodes[0],)
    graph = PackageGraph("python:pkg", "python", nodes, edges)
    summary = compute_all_cycles({graph.package: graph})[graph.package]
    assert summary.sccs == ((nodes,) if close_cycle else ())
    assert summary.acyclic == (() if close_cycle else nodes)
    assert summary.in_cycle == (len(nodes) if close_cycle else 0)


@pytest.mark.parametrize(
    "src, added_line, exempt",
    [
        ('GTEST_SKIP() << "reproducer: issue-123";', 1, True),
        ('GTEST_SKIP()\n  << "pending"\n  << "reproducer: issue-123";', 1, True),
        ('GTEST_SKIP("reproducer: issue-123");', 1, True),
        ('GTEST_SKIP(); // reproducer: comment', 1, False),
        ('GTEST_SKIP()\n  << "pending" // reproducer: comment\n  << issue;', 2, False),
        ('GTEST_SKIP()\n  << issue\n  ;', 3, False),
        ('GTEST_SKIP() << [] { return 1; }()\n  << "reproducer: issue-123";', 1, True),
        ('GTEST_SKIP() << "pending"; log("reproducer: unrelated");', 1, False),
    ],
)
def test_gtest_skip_message(src: str, added_line: int, exempt: bool) -> None:
    rel = "tests/skip.cpp"
    added = {rel: [(added_line, src.splitlines()[added_line - 1])]}
    findings = scan_diff_test_skips(added, head_sources={rel: src})
    if exempt:
        assert findings == []
    else:
        finding, = findings
        assert (finding.rule, finding.severity, finding.line) == ("goodfence-test-skip-added", "HARD FAIL", added_line)
        assert "reproducer:" in finding.expected


@pytest.mark.parametrize(
    "rel, src",
    [
        ("suite.cpp", 'TEST(Suite, DISABLED_Foo) { log("reproducer: issue-123"); }'),
        ("suite.js", 'it.only("reproducer: issue-123", () => {});'),
        ("suite.ts", 'fit("reproducer: issue-123", () => {});'),
        ("suite.ts", 'fdescribe("reproducer: issue-123", () => {});'),
    ],
)
def test_focused_and_disabled_findings_expect_active_test(rel: str, src: str) -> None:
    finding, = scan_diff_test_skips({rel: [(1, src)]})
    assert finding.rule == "goodfence-test-skip-added"
    assert finding.severity == "HARD FAIL"
    assert finding.expected == "active test"


@pytest.mark.parametrize(
    "pattern, path, matches",
    [
        ("src/**/*.pb.h", "src/foo.pb.h", True),
        ("src/**/*.pb.h", "src/a/foo.pb.h", True),
        ("src/**/*.pb.h", "src/a/b/foo.pb.h", True),
        ("src/**/*.pb.h", "other/foo.pb.h", False),
        ("a/**/b", "a/b", True),
        ("src/**/gen/**", "src/gen/x.py", True),
        ("a/**/b/**/c", "a/b/c", True),
        ("a/**/b/**/c", "a/x/b/y/z/c", True),
        (".github/**", ".github/x.py", True),
        (".github/**", ".github/a/b", True),
        (".github/**", ".github", False),
        (".github/**", "sub/.github/x.py", False),
        ("**/*.pb.h", "foo.pb.h", True),
        ("**/*.pb.h", "a/b/foo.pb.h", True),
        ("src/*.pb.h", "src/a/foo.pb.h", False),
    ],
)
def test_segment_globs(pattern: str, path: str, matches: bool) -> None:
    assert matches_any_glob(path, (pattern,)) is matches


@pytest.mark.parametrize("lang_label,initial_files,mut_file,mut_content", CYCLE_CASES)
def test_cycle_ratchet_and_monotonic_accept(
    lang_label: str, initial_files: dict[str, str], mut_file: str, mut_content: str, capsys
) -> None:
    """Verifies gated vs report-only cycle behavior and monotonic lock-in after fixing + `accept`."""
    is_default_gated = lang_label in GATED_CYCLE_LANGS

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, initial_files)
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline acyclic")

        (root / mut_file).write_text(mut_content, encoding="utf-8")
        rc, data = run_check_json(root, "--target", "HEAD", capsys=capsys)
        if is_default_gated:
            assert rc == 1, f"{lang_label} cycle escaped: {data}"
            cyc_findings = [f for f in data["findings"] if f["rule"] == "goodfence-cycle-new"]
            assert cyc_findings, f"{lang_label} expected goodfence-cycle-new, got {data['findings']}"
            assert "{" in cyc_findings[0]["actual"] and "modules)" in cyc_findings[0]["actual"], (
                f"cycle must report honest SCC member set: {cyc_findings[0]}"
            )
            assert "->" not in cyc_findings[0]["actual"], f"cycle must not fabricate arrows: {cyc_findings[0]}"
        else:
            assert rc == 0, f"{lang_label} should be report-only by default: {data}"
            cyc_findings = [f for f in data["findings"] if f["rule"] == "goodfence-cycle-report"]
            assert cyc_findings and cyc_findings[0]["severity"] == "WARN", f"{lang_label} expected WARN report: {data}"
            assert "{" in cyc_findings[0]["actual"] and "modules)" in cyc_findings[0]["actual"]
            assert "->" not in cyc_findings[0]["actual"]

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        cyclic_files = dict(initial_files)
        cyclic_files[mut_file] = mut_content
        cyclic_files[".goodfence/config.toml"] = 'schema = 1\n[cycles]\ngate = "all"\n'
        git_init_and_commit(root, cyclic_files)
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline cyclic")

        (root / mut_file).write_text(initial_files[mut_file], encoding="utf-8")
        assert cli_main(["accept", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "accept newly acyclic module")

        (root / mut_file).write_text(mut_content, encoding="utf-8")
        rc2, data2 = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc2 == 1, f"{lang_label} re-introduced cycle escaped after accept: {data2}"
        assert any(f["rule"] == "goodfence-cycle-new" for f in data2["findings"])


SUPPRESSION_CASES = [
    ("rust", "crates/demo/src/lib.rs", "pub fn f() -> i32 { 1 }\n", "#[allow(dead_code)]\npub fn f() -> i32 { 1 }\n"),
    ("python", "pkg/m.py", "def f():\n    return 1\n", "def f():\n    return 1  # noqa: F401\n"),
    ("cpp", "src/m.cpp", "int f() { return 1; }\n", "int f() { return 1; } // NOLINT(readability)\n"),
    (
        "csharp",
        "App/M.cs",
        "namespace App { public class M { public int F() { return 1; } } }\n",
        "#pragma warning disable CS0168\nnamespace App { public class M { public int F() { return 1; } } }\n",
    ),
    ("jsts", "src/m.ts", "export function f(): number { return 1; }\n", "// eslint-disable-next-line no-unused-vars\nexport function f(): number { return 1; }\n"),
    ("swift", "Sources/App/M.swift", "func f() -> Int { return 1 }\n", "// swiftlint:disable force_cast\nfunc f() -> Int { return 1 }\n"),
    ("kotlin", "app/M.kt", "package app.core\nfun f(): Int { return 1 }\n", 'package app.core\n@Suppress("UNUSED")\nfun f(): Int { return 1 }\n'),
]


@pytest.mark.parametrize("lang_label,rel_path,clean_src,supp_src", SUPPRESSION_CASES)
def test_suppression_ratchet_across_all_languages(
    lang_label: str, rel_path: str, clean_src: str, supp_src: str, capsys
) -> None:
    """Verifies `goodfence-suppression-grown` HARD FAIL when any lint suppression is added."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, {rel_path: clean_src})
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        (root / rel_path).write_text(supp_src, encoding="utf-8")
        rc, data = run_check_json(root, "--base", "HEAD", capsys=capsys)
        assert rc == 1, f"{lang_label} added suppression escaped: {data}"
        assert any(f["rule"] == "goodfence-suppression-grown" for f in data["findings"])


def test_new_cyclic_modules_in_existing_gated_package_hard_fail(capsys) -> None:
    """Brand-new `pkg/n1.py <-> pkg/n2.py` in a gated package (baseline in_cycle=0) MUST HARD FAIL."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(
            root,
            {
                "pkg/__init__.py": "",
                "pkg/a.py": "def fa():\n    return 1\n",
            },
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline with python:pkg in_cycle=0")

        # Negative control: adding new acyclic modules n1 -> n2 passes both local and CI checks
        git_run(root, "checkout", "-b", "feat/new-acyclic")
        (root / "pkg/n1.py").write_text("from pkg import n2\ndef f1():\n    return n2.f2()\n", encoding="utf-8")
        (root / "pkg/n2.py").write_text("def f2():\n    return 2\n", encoding="utf-8")
        git_commit_all(root, "add acyclic n1 -> n2")
        rc_ok, data_ok = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_ok == 0, f"Clean new acyclic modules should pass: {data_ok}"

        # Reproducer: brand-new mutual cycle n1 <-> n2 in existing gated package fails CI & local!
        (root / "pkg/n2.py").write_text("from pkg import n1\ndef f2():\n    return n1.f1()\n", encoding="utf-8")
        git_commit_all(root, "introduce new cycle n1 <-> n2")
        rc_ci, data_ci = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_ci == 1, f"CI check missed brand-new cycle n1 <-> n2: {data_ci}"
        cyc_ci = [f for f in data_ci["findings"] if f["rule"] == "goodfence-cycle-new"]
        assert cyc_ci and "{" in cyc_ci[0]["actual"] and "modules)" in cyc_ci[0]["actual"], data_ci
        assert "->" not in cyc_ci[0]["actual"], data_ci

        rc_loc, data_loc = run_check_json(root, "--target", "main", capsys=capsys)
        assert rc_loc == 1, f"Local team check missed brand-new cycle n1 <-> n2: {data_loc}"
        assert any(f["rule"] == "goodfence-cycle-new" for f in data_loc["findings"])

    # Existing legacy cycle (in_cycle=2): adding another brand-new cycle grows in_cycle 2->4 and HARD FAILS!
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(
            root,
            {
                "pkg/__init__.py": "",
                "pkg/x.py": "from pkg import y\ndef fx(): return y.fy()\n",
                "pkg/y.py": "from pkg import x\ndef fy(): return x.fx()\n",
            },
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline with legacy in_cycle=2")

        # Negative control: untouched legacy cycle still passes
        rc_leg, data_leg = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc_leg == 0, data_leg

        # Adding brand-new n1 <-> n2 raises in_cycle 2 -> 4 -> HARD FAIL!
        (root / "pkg/n1.py").write_text("from pkg import n2\ndef f1(): return n2.f2()\n", encoding="utf-8")
        (root / "pkg/n2.py").write_text("from pkg import n1\ndef f2(): return n1.f1()\n", encoding="utf-8")
        rc_grow, data_grow = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc_grow == 1, f"Cycle count growth 2->4 escaped: {data_grow}"
        assert any(f["rule"] == "goodfence-cycle-new" for f in data_grow["findings"])


def test_count_neutral_cycle_swap_hard_fails_and_legacy_baseline_still_supported(capsys) -> None:
    """Breaking legacy `x <-> y` while introducing new `n1 <-> n2` HARD FAILS; legacy baselines without `cyclic` stay compatible."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(
            root,
            {
                "pkg/__init__.py": "",
                "pkg/x.py": "from pkg import y\ndef fx(): return y.fy()\n",
                "pkg/y.py": "from pkg import x\ndef fy(): return x.fx()\n",
                "pkg/z.py": "def fz(): return 1\n",
            },
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        bl_text = (root / ".goodfence/baseline.toml").read_text(encoding="utf-8")
        assert 'cyclic = ["pkg.x", "pkg.y"]' in bl_text, f"Expected cyclic allowlist in baseline.toml:\n{bl_text}"
        git_commit_all(root, "baseline with legacy x <-> y cyclic allowlist")

        # Negative control 1: untouched legacy cycle passes both --ci and local
        git_run(root, "checkout", "-b", "feat/clean-legacy")
        (root / "pkg/z.py").write_text("def fz(): return 2\n", encoding="utf-8")
        git_commit_all(root, "touch acyclic z cleanly")
        rc_ok, data_ok = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_ok == 0, f"Untouched legacy cycle should pass: {data_ok}"

        # Negative control 2: breaking x <-> y cleanly (0 cycles) passes!
        (root / "pkg/y.py").write_text("def fy(): return 0\n", encoding="utf-8")
        git_commit_all(root, "break legacy cycle cleanly")
        rc_brk, data_brk = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_brk == 0, f"Breaking legacy cycle cleanly should pass: {data_brk}"

        # Reproducer: break x <-> y AND introduce count-neutral new n1 <-> n2 (in_cycle still 2!) -> HARD FAIL!
        (root / "pkg/n1.py").write_text("from pkg import n2\ndef f1(): return n2.f2()\n", encoding="utf-8")
        (root / "pkg/n2.py").write_text("from pkg import n1\ndef f2(): return n1.f1()\n", encoding="utf-8")
        git_commit_all(root, "count-neutral swap x<->y to n1<->n2")
        rc_swap_ci, data_swap_ci = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_swap_ci == 1, f"Count-neutral cycle swap escaped --ci: {data_swap_ci}"
        assert any(f["rule"] == "goodfence-cycle-new" and "pkg.n1" in f["symbol"] for f in data_swap_ci["findings"]), data_swap_ci

        rc_swap_loc, data_swap_loc = run_check_json(root, "--target", "main", capsys=capsys)
        assert rc_swap_loc == 1, f"Count-neutral cycle swap escaped local: {data_swap_loc}"
        assert any(f["rule"] == "goodfence-cycle-new" for f in data_swap_loc["findings"]), data_swap_loc

        # Backward compatibility: legacy baseline without `cyclic` key still parses and passes untouched legacy cycle!
        git_run(root, "checkout", "main")
        bl_legacy = "\n".join(ln for ln in bl_text.splitlines() if not ln.startswith("cyclic = ")) + "\n"
        (root / ".goodfence/baseline.toml").write_text(bl_legacy, encoding="utf-8")
        git_commit_all(root, "legacy baseline without cyclic key")
        rc_leg, data_leg = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc_leg == 0, f"Legacy baseline without cyclic key should remain compatible: {data_leg}"


def test_report_and_check_render_scc_honestly_without_fabricating_edges(capsys) -> None:
    """3-module cycle `a -> c -> b -> a` renders as `{pkg.a, pkg.b, pkg.c} (3 modules)` and NEVER fabricates `a -> b`."""
    import json

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(
            root,
            {
                "pkg/__init__.py": "",
                "pkg/a.py": "from pkg import c\ndef fa(): return c.fc()\n",
                "pkg/b.py": "def fb(): return 1\n",
                "pkg/c.py": "from pkg import b\ndef fc(): return b.fb()\n",
            },
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "acyclic a -> c -> b")

        # Close the 3-cycle in reverse alphabetical order: a -> c -> b -> a (NO edge a -> b!)
        (root / "pkg/b.py").write_text("from pkg import a\ndef fb(): return a.fa()\n", encoding="utf-8")

        # 1. Text report prints honest SCC set and never fabricates `pkg.a -> pkg.b`
        assert cli_main(["report", "--root", str(root)]) == 0
        text_out = capsys.readouterr().out
        assert "python:pkg: {pkg.a, pkg.b, pkg.c} (3 modules)" in text_out, text_out
        assert "pkg.a -> pkg.b" not in text_out, text_out
        assert " -> " not in text_out, text_out

        # 2. JSON report exposes exact SCC member list and omits fabricated arrow paths
        assert cli_main(["report", "--root", str(root), "--json"]) == 0
        json_out = capsys.readouterr().out
        rep = json.loads(json_out)
        assert rep["cycles"]["python:pkg"]["sccs"] == [["pkg.a", "pkg.b", "pkg.c"]], rep
        assert "paths" not in rep["cycles"]["python:pkg"], rep
        assert "pkg.a -> pkg.b" not in json_out, json_out

        # 3. `goodfence check` finding also reports honest SCC set without fabricating `pkg.a -> pkg.b`
        rc, data = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc == 1, data
        cyc_findings = [f for f in data["findings"] if f["rule"] == "goodfence-cycle-new"]
        assert cyc_findings, data
        for finding in cyc_findings:
            assert "{pkg.a, pkg.b, pkg.c} (3 modules)" in finding["actual"], finding
            assert "pkg.a -> pkg.b" not in finding["actual"] and "pkg.a -> pkg.b" not in finding["detail"], finding


def test_template_hole_comments_are_reported():
    files = {
        "web/app.ts": "const text = `// @ts-ignore ${\n/* eslint-disable no-alert */\nflag +\n// @ts-ignore\nvalue}`;",
        "Sources/App/M.swift": 'let text = "value \\(/* swiftlint:disable force_cast */ x)"',
        "App/Code.cs": '$@"{\n#pragma warning disable CS0168\nx}";',
    }
    assert {(hit.rel_path, hit.line, hit.kind) for hit in scan_files(files).suppressions} == {
        ("web/app.ts", 2, "eslint-disable"), ("web/app.ts", 4, "@ts-ignore"),
        ("Sources/App/M.swift", 1, "swiftlint:disable"), ("App/Code.cs", 2, "#pragma warning disable"),
    }


def test_csharp_suppression_attribute_targets_and_optional_suffix():
    src = (
        '[assembly: global::System.Diagnostics.CodeAnalysis.SuppressMessageAttribute("x", "CA1000")]\n'
        '[module: Obsolete, SuppressMessage("x", "CA1001")]\n'
        '[SuppressMessageAttribute("x", "CA1002")]\nclass C {}\n'
    )
    hits = scan_files({"App/Code.cs": src}).suppressions
    assert [(h.line, h.kind, h.lint) for h in hits] == [
        (1, "[SuppressMessage]", '"x", "CA1000"'),
        (2, "[SuppressMessage]", '"x", "CA1001"'),
        (3, "[SuppressMessage]", '"x", "CA1002"'),
    ]


def test_cycle_cap_still_applies_after_waiving_a_protected_module():
    from datetime import date

    from goodfence.cycles import evaluate_cycles
    from goodfence.model import CycleSummary
    from goodfence.ratchet import Waiver, apply_waivers_tracked

    package = "python:p"
    current = CycleSummary(package, 4, 4, (), ("a", "b", "y", "z"), (("a", "b"), ("y", "z")))
    findings = evaluate_cycles({package: current}, {package: {"in_cycle": 3, "acyclic": ["a"]}})
    waiver = Waiver("W-cycle", "goodfence-cycle-new", "existing migration", date(2099, 1, 1), "python:p::a")
    remaining, _, used = apply_waivers_tracked(findings, [waiver])
    assert used == {"W-cycle"}
    assert "python:p::y" in {f.symbol for f in remaining}


def test_globs_preserve_literal_backslash_and_allow_trailing_separator():
    from goodfence.config import DEFAULT_GENERATED_GLOBS

    assert not matches_any_glob(r"x\build\generated\evil.py", DEFAULT_GENERATED_GLOBS)
    assert matches_any_glob("x/build/generated/evil.py", DEFAULT_GENERATED_GLOBS)
    assert matches_any_glob("dir/x", ("dir/**/",))
    assert not matches_any_glob("dir/x.py", ("*.py",))
    assert matches_any_glob("dir/x.py", ("**/*.py",))


def test_graph_diagnostics_have_independent_defaults() -> None:
    graph = PackageGraph("python:pkg", "python", (), {}, 3)
    assert graph.unresolved_edges == 3
    assert graph.parse_skipped == graph.cross_shard_edges == ()
    first = ScanSnapshot()
    first.parse_skipped["python:pkg"] = ["pkg/broken.py"]
    first.cross_shard_edges["python:pkg"] = [("python:pkg", "python:other")]
    assert ScanSnapshot().parse_skipped == ScanSnapshot().cross_shard_edges == {}


def test_language_aliases_use_config_single_source(monkeypatch) -> None:
    assert resolve_langs("ts,c++,cs,swift,py,rs") == ["jsts", "cpp", "csharp", "mobile", "python", "rust"]
    monkeypatch.setattr(config, "LANG_ALIASES", {"example": "python"})
    assert resolve_langs("example") == ["python"]


def test_python_bom_preserves_extraction_and_records_invalid_source() -> None:
    rel = "pkg/a.py"
    body = "from pkg import b\n\n\ndef calc(value):\n    return b.transform(value + 1)  # noqa: E501\n"
    files = {"pkg/__init__.py": "", "pkg/b.py": "from pkg import a\n"}
    clean = scan_files({**files, rel: body}, ["python"])
    snap = scan_files({**files, rel: "\ufeff" + body, "pkg/bad.py": "def (\n"}, ["python"])
    assert len(snap.functions) == 1 and snap.functions == clean.functions
    assert snap.suppressions == clean.suppressions
    assert snap.file_token_counts[rel] == clean.file_token_counts[rel]
    assert compute_all_cycles(snap.graphs)["python:pkg"].cyclic == ("pkg.a", "pkg.b")
    assert snap.parse_skipped == {"python:pkg": ["pkg/bad.py"]}
    assert snap.graphs["python:pkg"].parse_skipped == ("pkg/bad.py",)


def test_python_source_bytes_honor_encoding_cookie() -> None:
    rel = "pkg/encoded.py"
    src = "#!/usr/bin/env python\n# coding: latin-1\ndef café(x):\n    return x.compute(x + 1)\n"
    funcs, _, _, graphs, _ = scan_python({rel: src.encode("latin-1")})
    assert [fn.fn_id for fn in funcs] == [f"{rel}::café"]
    assert graphs["python:pkg"].parse_skipped == ()


def test_valid_python_with_bare_cr_tokenize_failure_counts_as_suppressed() -> None:
    rel = "pkg/a.py"
    src = "def f():\r    if True:\n        x = 0\n    x += 1\n    # noqa: F401\n    return x\n"
    ast.parse(src)
    snap = scan_files({rel: src}, ["python"])
    assert snap.parse_skipped == {}
    assert [(h.rel_path, h.line, h.kind) for h in snap.suppressions] == [(rel, 1, "tokenize-error")]
    assert snap.suppression_counts == {"python:pkg": 1}
    assert scan_files({rel: src.replace("\r", "\n")}, ["python"]).suppressions[0].line == 5


@pytest.mark.parametrize(("comment", "lint"), [
    ("# RuFf: NoQa", "# noqa"),
    ("# ruff: noqa: F401", "F401"),
    ("# FlAkE8: NoQa", "# noqa"),
    ("# flake8: noqa: E501", "E501"),
])
def test_python_tool_prefixed_noqa(comment: str, lint: str) -> None:
    snap = scan_files({"pkg/a.py": f"label = {comment!r}\n{comment}\n"}, ["python"])
    assert [(h.line, h.kind, h.lint) for h in snap.suppressions] == [(2, "# noqa", lint)]


@pytest.mark.parametrize(("output", "source"), [
    (".js", ".ts"), (".js", ".tsx"), (".mjs", ".mts"), (".cjs", ".cts"),
])
def test_nodenext_specifier_resolves_to_typescript_source(output: str, source: str) -> None:
    target = f"app/b{source}"
    files = {"app/a.ts": f'import "./b{output}";\n', target: 'import "./a.js";\n'}
    snap = scan_files(files, ["jsts"])
    graph = snap.graphs["jsts:app"]
    assert graph.edges == {"app/a.ts": (target,), target: ("app/a.ts",)}
    assert graph.unresolved_edges == 0
    exact = f"app/b{output}"
    assert scan_files({**files, exact: ""}, ["jsts"]).graphs["jsts:app"].edges["app/a.ts"] == (exact,)


@pytest.mark.parametrize(("lang", "left", "right", "files"), [
    ("python", "app", "shared", {
        "app/__init__.py": "", "shared/__init__.py": "",
        "app/a.py": "from shared import b\nimport shared.b\nimport external\n",
        "shared/b.py": "import app.a\n",
    }),
    ("jsts", "app", "shared", {
        "app/a.ts": 'import "../shared/b.js";\nimport "../shared/b";\n', "shared/b.ts": 'import "../app/a";\n',
    }),
    ("cpp", "include", "src", {
        "include/a.h": '#include "../src/b.h"\n', "src/b.h": '#include "a.h"\n',
    }),
])
def test_cross_shard_edges_survive_scan_aggregation(lang: str, left: str, right: str, files: dict[str, str]) -> None:
    src, dst = f"{lang}:{left}", f"{lang}:{right}"
    snap = scan_files(files, [lang])
    assert snap.cross_shard_edges == {src: [(src, dst)], dst: [(dst, src)]}
    for pkg, edges in snap.cross_shard_edges.items():
        graph = snap.graphs[pkg]
        assert graph.cross_shard_edges == tuple(edges)
        assert graph.unresolved_edges == 0
        assert all(set(targets) <= set(graph.nodes) for targets in graph.edges.values())


def test_cpp_suffix_tie_prefers_closest_directory_and_leaves_equal_matches_unresolved() -> None:
    rel = "engine/core/a.h"
    real = "engine/detail/b.h"
    files = {
        rel: '#include "detail/b.h"\n',
        real: '#include "../core/a.h"\n',
        "engine_other/detail/b.h": "",
    }
    snap = scan_files(files, ["cpp"])
    assert snap.graphs["cpp:engine"].edges[rel] == (real,)
    assert compute_all_cycles(snap.graphs)["cpp:engine"].cyclic == (rel, real)
    graph = scan_files({**files, "engine/decoy/detail/b.h": ""}, ["cpp"]).graphs["cpp:engine"]
    assert graph.edges[rel] == ()
    assert graph.unresolved_edges == 1


def test_rust_manifest_custom_lib_and_bin_roots_and_raw_paths(tmp_path: Path) -> None:
    files = {
        "crates/demo/Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\n'
        '[lib]\npath = "core/entry.rs"\n[[bin]]\nname = "tool"\npath = "cmd/run.rs"\n',
        "crates/demo/core/entry.rs": '#[path = r"defs/alpha.rs"]\nmod a;\nmod b;\n',
        "crates/demo/core/defs/alpha.rs": "use crate::b;\n",
        "crates/demo/core/b.rs": "use crate::a;\n",
        "crates/demo/cmd/run.rs": '#[path = r#"other/beta.rs"#]\nmod b;\nmod a;\n',
        "crates/demo/cmd/a.rs": "use crate::b;\n",
        "crates/demo/cmd/other/beta.rs": "use crate::a;\n",
        "crates/demo/src/lib.rs": "mod decoy;\n",
        "crates/demo/settings.toml": 'setting = "value"\n',
    }
    commit = git_init_and_commit(tmp_path, files)
    snap = scan_repository(tmp_path, ["rust"])
    assert snap.graphs == scan_files(files, ["rust"]).graphs
    tree_files, error = walk_tree_files(tmp_path, commit, LANG_REGISTRY["rust"][0])
    assert error is None
    assert scan_files(tree_files, ["rust"]).graphs == snap.graphs
    assert set(snap.graphs) == {"rust:crates/demo", "rust:crates/demo::bin/tool"}
    for graph in snap.graphs.values():
        assert graph.edges == {"a": ("b",), "b": ("a",), "crate": ()}
        assert graph.unresolved_edges == 0
    assert set(snap.files_by_lang["rust"]) == {path for path in files if path.endswith(".rs")}


def test_rust_malformed_manifest_falls_back_to_conventional_roots() -> None:
    files = {"demo/src/lib.rs": "mod a;\n", "demo/src/a.rs": ""}
    expected = scan_files(files, ["rust"]).graphs
    assert expected["rust:demo"].nodes == ("a", "crate")
    assert scan_files({**files, "demo/Cargo.toml": "[lib\n"}, ["rust"]).graphs == expected


def test_rust_expect_and_conditional_lint_suppressions() -> None:
    snap = scan_files({"src/lib.rs": '''#![expect(dead_code)]
#[expect(clippy::needless_return, reason = "technical, debt")]
#[cfg_attr(any(unix, windows), allow(unused_imports), expect(unused_variables))]
#[cfg_attr(feature = "expect(unused)", doc = "allow(unused)")]
#[allow(unused_mut)]
pub fn f() {}
'''}, ["rust"])
    assert [(h.line, h.kind, h.lint) for h in snap.suppressions] == [
        (1, "#![expect]", "dead_code"),
        (2, "#[expect]", "clippy::needless_return"),
        (3, "#[allow]", "unused_imports"),
        (3, "#[expect]", "unused_variables"),
        (5, "#[allow]", "unused_mut"),
    ]


@pytest.mark.parametrize(("lang", "rel", "src", "expected"), [
    ("csharp", "src/A.cs", 'class A { [@SuppressMessage("Cat", "Rule")] void M() {} }\n', [("[SuppressMessage]", 1)]),
    ("csharp", "src/A.cs", 'class A { [\\u0053uppressMessage("Cat", "Rule")] void M() {} }\n', [("[SuppressMessage]", 1)]),
    ("csharp", "src/A.cs", 'class A { [\\U00000053uppressMessage("Cat", "Rule")] void M() {} }\n', [("[SuppressMessage]", 1)]),
    ("mobile", "src/A.kt", '@`Suppress`("UNUSED")\nfun f() {}\n', [("@Suppress", 1)]),
    ("rust", "src/lib.rs", "#[r#allow(dead_code)]\n#![r#expect(unused)]\nfn f() {}\n", [("#[allow]", 1), ("#![expect]", 2)]),
])
def test_canonical_suppressions_across_csharp_kotlin_and_rust(
    lang: str, rel: str, src: str, expected: list[tuple[str, int]],
) -> None:
    snap = scan_files({rel: src}, [lang])
    assert [(h.kind, h.line) for h in snap.suppressions] == expected


@pytest.mark.parametrize("inc_a", [
    '#include \\\n"b.h"\n',
    '#include \\\r\n"b.h"\n',
    '#inc\\\nlude "b.h"\n',
    '#inc\\\r\nlude "b.h"\n',
    '#include"b.h"\n',
    '#include "b\\\n.h"\n',
])
@pytest.mark.parametrize("ext", [".h", ".c"])
def test_cpp_spliced_include_and_no_space_quote_cycles(inc_a: str, ext: str) -> None:
    a_rel = f"pkg/a{ext}"
    b_rel = "pkg/b.h"
    files = {a_rel: inc_a, b_rel: f'#include"a{ext}"\n'}
    snap = scan_files(files, ["cpp"])
    graph = snap.graphs["cpp:pkg"]
    assert graph.edges[a_rel] == (b_rel,)
    assert graph.edges[b_rel] == (a_rel,)
    assert compute_all_cycles(snap.graphs)["cpp:pkg"].cyclic == (a_rel, b_rel)


@pytest.mark.parametrize("inc_a", [
    '#include /* \\\n */ "b.h"\n',
    '#include /* \\\r\n */ "b.h"\n',
    '#/* \\\n */include "b.h"\n',
    '#/* \\\r\n */include "b.h"\n',
    '#include \\ \n"b.h"\n',
    '#include \\\t\r\n"b.h"\n',
    '#include /\\\n* c *\\\n/ "b.h"\n',
    '#include "b\\ \n.h"\n',
])
@pytest.mark.parametrize("ext", [".c", ".h", ".hpp", ".cpp"])
def test_cpp_spliced_directive_comments_and_whitespace_across_dialects(inc_a: str, ext: str) -> None:
    a_rel = f"pkg/a{ext}"
    b_rel = "pkg/b.h"
    files = {a_rel: inc_a, b_rel: f'#include "a{ext}"\n'}
    snap = scan_files(files, ["cpp"])
    graph = snap.graphs["cpp:pkg"]
    assert graph.edges[a_rel] == (b_rel,)
    assert graph.edges[b_rel] == (a_rel,)
    assert compute_all_cycles(snap.graphs)["cpp:pkg"].cyclic == (a_rel, b_rel)
