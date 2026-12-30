"""PowerShell gate-bypass, suppression, edge resolution, and function-clone tests."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
from pathlib import Path
import time
from typing import Any

import pytest

from goodfence.langs._script_common import Match, ScriptFacts
from goodfence.langs.pwsh import scan
from goodfence.script_config import DEFAULT_SCRIPT_CONFIG, ScriptConfig

HERE = Path(__file__).resolve().parent
CASES_DATA: dict[str, list[dict[str, Any]]] = json.loads(
    (HERE / "pwsh_cases.json").read_text(encoding="utf-8")
)


def _make_lookup(files: list[str]) -> tuple[Callable[[str], Match], list[str]]:
    """Case-exact then single case-insensitive snapshot lookup without touching disk."""
    exact = set(files)
    by_lower: dict[str, list[str]] = {}
    for item in files:
        by_lower.setdefault(item.lower(), []).append(item)
    calls: list[str] = []

    def lookup(candidate: str) -> Match:
        calls.append(candidate)
        if candidate in exact:
            return Match.one(candidate)
        matches = by_lower.get(candidate.lower(), [])
        if len(matches) == 1:
            return Match.one(matches[0])
        if len(matches) > 1:
            return Match.MANY
        return Match.NONE

    return lookup, calls


@pytest.mark.parametrize(
    "case",
    CASES_DATA["gate_cases"],
    ids=[c["name"] for c in CASES_DATA["gate_cases"]],
)
def test_pwsh_gate_cases_and_known_false_negatives(case: dict[str, Any]) -> None:
    prefix = "$ErrorActionPreference='Stop'\n" if case["prefix_eap_stop"] else ""
    src = (prefix + str(case["body"]) + "\n").encode("utf-8")
    facts = scan(src, "gate.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.limit is None, f"unexpected limit: {facts.limit}"
    got = sorted({hit.kind for hit in facts.bypasses})
    assert got == sorted(case["want"])
    for hit in facts.bypasses:
        assert hit.rule == "goodfence-gate-bypass-added"
        assert hit.statement != ""


def test_pwsh_known_false_negatives_all_present() -> None:
    fn_names = {c["name"] for c in CASES_DATA["gate_cases"] if c["known_fn"]}
    expected = {
        "FN & (gcm)",
        "FN bare native, no tail",
        "FN later native resets",
        "FN || then $?",
        "FN Invoke-Expression",
        "FN splat",
        "FN PSDefault",
    }
    assert expected <= fn_names


@pytest.mark.parametrize(
    "case",
    CASES_DATA["suppressions"],
    ids=[c["name"] for c in CASES_DATA["suppressions"]],
)
def test_pwsh_suppressions(case: dict[str, object]) -> None:
    src = str(case["src"]).encode("utf-8")
    facts = scan(src, "supp.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.limit is None
    got = [[s.line, s.kind, s.lint, s.target] for s in facts.suppressions]
    assert got == case["want"]


@pytest.mark.parametrize(
    "case",
    CASES_DATA["edges"],
    ids=[c["name"] for c in CASES_DATA["edges"]],
)
def test_pwsh_edge_resolution(case: dict[str, Any]) -> None:
    lookup, _ = _make_lookup(list(case["files"]))
    cfg = ScriptConfig(source_roots=tuple(case["roots"]))
    src = str(case["src"]).encode("utf-8")
    facts = scan(src, str(case["path"]), cfg, lookup)
    assert facts.limit is None
    got = [[e.line, e.kind, e.raw, e.target, e.status] for e in facts.edges]
    assert got == case["want"]


def test_pwsh_custom_gate_commands() -> None:
    cfg = ScriptConfig(gate_commands=("just verify", "Invoke-MyCheck", "./custom_gate.ps1"))
    src = (
        "$ErrorActionPreference='Stop'\n"
        "just verify || $(exit 0)\n"
        "try { just verify } catch {}\n"
        "Invoke-MyCheck -ErrorAction Ignore\n"
        "./custom_gate.ps1 -EA 0\n"
    ).encode("utf-8")
    facts = scan(src, "custom.ps1", cfg, lambda _: Match.NONE)
    assert facts.limit is None
    got = [(b.line, b.kind, b.gate) for b in facts.bypasses]
    assert got == [
        (2, "or-noop", "just verify"),
        (4, "ea-silent", "invoke-mycheck"),
        (5, "ea-silent", "./custom_gate.ps1"),
    ]


def test_pwsh_enclosing_function_and_statement_identity() -> None:
    src = (
        "function Alpha {\n"
        "  pytest || $(exit 0)\n"
        "}\n"
        "function Beta {\n"
        "  Invoke-Pester -EA Ignore\n"
        "}\n"
    ).encode("utf-8")
    facts = scan(src, "fns.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.limit is None
    assert [(b.enclosing_function, b.kind, b.gate) for b in facts.bypasses] == [
        ("alpha", "or-noop", "pytest"),
        ("beta", "ea-silent", "invoke-pester"),
    ]
    assert facts.bypasses[0].statement == "pytest || $( exit N"
    assert facts.bypasses[1].statement == "invoke-pester -ea S"


def test_pwsh_function_spans_and_clone_normalization() -> None:
    src = (
        "function Run-Check {\n"
        "  param($Name)\n"
        "  Write-Host \"hello $Name\"\n"
        "  $x = Get-Item -Path ./foo\n"
        "  if ($x) {\n"
        "    Invoke-Pester -Path $x\n"
        "  }\n"
        "}\n"
    ).encode("utf-8")
    facts = scan(src, "clones.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.limit is None
    assert len(facts.functions) == 1
    fn = facts.functions[0]
    assert fn.name == "Run-Check"
    assert fn.line == 1
    assert fn.end_line == 8
    norm_list = [s.norm_tokens for s in fn.statements]
    assert norm_list == [
        ("param", "(", "$"),
        ("$", "=", "get-item", "-path", "S"),
        ("if", "(", "$"),
        ("invoke-pester", "-path", "$"),
    ]
    assert fn.body_tokens == sum(len(t) for t in norm_list)
    for stmt in fn.statements:
        expected_key = hashlib.blake2s(" ".join(stmt.norm_tokens).encode("utf-8"), digest_size=8).digest()
        assert stmt.key8 == expected_key
        assert stmt.token_count == len(stmt.norm_tokens)


def test_pwsh_full_facts_canonical_parity_digest() -> None:
    extents_data: dict[str, list[dict[str, Any]]] = json.loads(
        (HERE / "pwsh_extents.json").read_text(encoding="utf-8")
    )

    def serialize(facts: ScriptFacts) -> dict[str, Any]:
        return {
            "lc": facts.line_count,
            "tc": facts.token_count,
            "lim": None if facts.limit is None else [facts.limit.cause, facts.limit.line, facts.limit.rule],
            "fn": [
                [
                    fn.name,
                    fn.line,
                    fn.end_line,
                    fn.body_tokens,
                    [[s.key8.hex(), s.token_count, list(s.norm_tokens)] for s in fn.statements],
                ]
                for fn in facts.functions
            ],
            "sup": [[s.line, s.kind, s.lint, s.target] for s in facts.suppressions],
            "byp": [
                [b.line, b.kind, b.gate, b.enclosing_function, b.statement, b.rule]
                for b in facts.bypasses
            ],
            "edg": [[e.line, e.raw, e.kind, e.target, e.status] for e in facts.edges],
        }

    rows: list[list[Any]] = []
    for c in CASES_DATA["gate_cases"]:
        pre = "$ErrorActionPreference='Stop'\n" if c["prefix_eap_stop"] else ""
        rows.append(["gate", c["name"], serialize(scan((pre + c["body"] + "\n").encode("utf-8"), "gate.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE))])
    for c in CASES_DATA["suppressions"]:
        rows.append(["supp", c["name"], serialize(scan(c["src"].encode("utf-8"), "supp.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE))])
    for c in CASES_DATA["limits"]:
        rows.append(["lim", c["name"], serialize(scan(c["src"].encode("utf-8"), "limit.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE))])
    for c in CASES_DATA["edges"]:
        lookup, _ = _make_lookup(list(c["files"]))
        cfg = ScriptConfig(source_roots=tuple(c["roots"]))
        rows.append(["edge", c["name"], serialize(scan(c["src"].encode("utf-8"), c["path"], cfg, lookup))])
    for c in extents_data["cases"]:
        rows.append(["ext", c["name"], serialize(scan(c["src"].encode("utf-8"), "ext.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE))])
    payload = "\n".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False, sort_keys=True) for r in rows)
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    assert len(rows) == 409
    assert digest == "bd0c1c836d50a7d72749e328bbc3d0d9096153f5c46987760e7bb5e27be0e044"


def test_pwsh_allman_function_spans_and_psd1_no_gates() -> None:
    src = (
        "function Big\n\n\n\n\n{\n1\n2\n3\n4\n5\n6\n}\n"
        "function WithParam\n($a)\n\n{\n  Write-Host $a\n}\n"
    ).encode("utf-8")
    facts = scan(src, "allman.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.limit is None
    assert [(f.name, f.line, f.end_line) for f in facts.functions] == [
        ("Big", 1, 13),
        ("WithParam", 14, 19),
    ]
    manifest_src = (
        "@{\n"
        "  RootModule = '../secret/s.psm1'\n"
        "  ScriptsToProcess = @('../secret/init.ps1')\n"
        "}\n"
    ).encode("utf-8")
    lookup, _ = _make_lookup(["secret/s.psm1", "secret/init.ps1"])
    mf = scan(manifest_src, "app/m.psd1", DEFAULT_SCRIPT_CONFIG, lookup)
    assert mf.limit is None
    assert mf.bypasses == () and mf.functions == () and mf.suppressions == ()
    assert [(e.line, e.kind, e.target, e.status) for e in mf.edges] == [
        (2, "import", "secret/s.psm1", "resolved"),
        (3, "dot", "secret/init.ps1", "resolved"),
    ]


def test_pwsh_i3_callgraph_mesh11_and_chain5000() -> None:
    calls = "; ".join(f"f{j}" for j in range(11))
    mesh11 = ("\n".join(f"function f{i} {{ {calls} }}" for i in range(11)) + "\nf0\n").encode("utf-8")
    t0 = time.perf_counter()
    fm = scan(mesh11, "mesh11.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    dt = time.perf_counter() - t0
    assert fm.limit is None and fm.bypasses == () and dt < 2.0, f"mesh11 took {dt:.3f}s"

    chain5000 = (
        "\n".join(f"function f{i} {{ f{i + 1} }}" for i in range(4999))
        + "\nfunction f4999 { pytest }\nf0\nexit 0\n"
    ).encode("utf-8")
    fc = scan(chain5000, "chain5000.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert fc.limit is None
    assert [(b.line, b.kind, b.gate) for b in fc.bypasses] == [(5001, "exit-0", "f0")]


def test_pwsh_i3_r2_mc2_param_default_pend_threading() -> None:
    cases = [
        ("param($x = (pytest))\nexit 0\n", [(1, "exit-0", "pytest")]),
        ("param($x = $(pytest))\nexit 0\n", [(1, "exit-0", "pytest")]),
        ("[CmdletBinding()]\nparam([string]$x = (pytest))\nexit 0\n", [(2, "exit-0", "pytest")]),
        ("param($x = (pytest))\n$global:LASTEXITCODE = 0\nexit $LASTEXITCODE\n", [(1, "status-reset", "pytest")]),
        ("param($x = (pytest))\nif ($LASTEXITCODE -ne 0) { exit 1 }\nexit 0\n", []),
    ]
    for src, expected in cases:
        facts = scan(src.encode("utf-8"), "mc2.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert facts.limit is None, src
        assert [(b.line, b.kind, b.gate) for b in facts.bypasses] == expected, src
