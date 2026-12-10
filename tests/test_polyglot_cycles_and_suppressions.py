"""Polyglot module-cycle Tarjan SCC and lint-suppression ratchet tests across all 7 languages."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from goodfence.cli import main as cli_main
from tests._kit import git_commit_all, git_init_and_commit, run_check_json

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
    from tests._kit import git_run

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
    from tests._kit import git_run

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
