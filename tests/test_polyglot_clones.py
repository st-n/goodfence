"""Polyglot clone detection and local-renaming evasion resistance tests across all 7 languages."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from goodfence.cli import main as cli_main
from tests._kit import git_commit_all, git_init_and_commit, run_check_json


def _rust_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"    let mut {acc}: i64 = {var_a}.scale_factor() + {var_b}.offset_bias();"]
    for k in range(1, 16):
        lines.append(
            f"    if {acc}.wrapping_add({k}) > {var_a}.limit_{k}() {{ "
            f"{acc} = {acc}.saturating_mul({var_b}.weight_{k}()) + {var_a}.bias_{k}(); }}"
        )
    lines.append(f"    {acc}.clamp_range({var_a}.min_val(), {var_b}.max_val())")
    return "\n".join(lines)


def _python_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"    {acc} = {var_a}.scale_factor() + {var_b}.offset_bias()"]
    for k in range(1, 16):
        lines.append(
            f"    if {acc} + {k} > {var_a}.limit_{k}():\n"
            f"        {acc} = ({acc} * {var_b}.weight_{k}()) + {var_a}.bias_{k}()"
        )
    lines.append(f"    return {acc}.clamp_range({var_a}.min_val(), {var_b}.max_val())")
    return "\n".join(lines)


def _cpp_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"    long {acc} = {var_a}.scale_factor() + {var_b}.offset_bias();"]
    for k in range(1, 16):
        lines.append(
            f"    if ({acc} + {k} > {var_a}.limit_{k}()) {{ "
            f"{acc} = {acc} * {var_b}.weight_{k}() + {var_a}.bias_{k}(); }}"
        )
    lines.append(f"    return {acc}.clamp_range({var_a}.min_val(), {var_b}.max_val());")
    return "\n".join(lines)


def _csharp_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"        long {acc} = {var_a}.ScaleFactor() + {var_b}.OffsetBias();"]
    for k in range(1, 16):
        lines.append(
            f"        if ({acc} + {k} > {var_a}.Limit{k}()) {{ "
            f"{acc} = {acc} * {var_b}.Weight{k}() + {var_a}.Bias{k}(); }}"
        )
    lines.append(f"        return {acc}.ClampRange({var_a}.MinVal(), {var_b}.MaxVal());")
    return "\n".join(lines)


def _jsts_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"  let {acc} = {var_a}.scaleFactor() + {var_b}.offsetBias();"]
    for k in range(1, 16):
        lines.append(
            f"  if ({acc} + {k} > {var_a}.limit{k}()) {{ "
            f"{acc} = {acc} * {var_b}.weight{k}() + {var_a}.bias{k}(); }}"
        )
    lines.append(f"  return {acc}.clampRange({var_a}.minVal(), {var_b}.maxVal());")
    return "\n".join(lines)


def _swift_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"    var {acc} = {var_a}.scaleFactor() + {var_b}.offsetBias()"]
    for k in range(1, 16):
        lines.append(
            f"    if {acc} + {k} > {var_a}.limit{k}() {{ "
            f"{acc} = {acc} * {var_b}.weight{k}() + {var_a}.bias{k}() }}"
        )
    lines.append(f"    return {acc}.clampRange({var_a}.minVal(), {var_b}.maxVal())")
    return "\n".join(lines)


def _kotlin_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"    var {acc} = {var_a}.scaleFactor() + {var_b}.offsetBias()"]
    for k in range(1, 16):
        lines.append(
            f"    if ({acc} + {k} > {var_a}.limit{k}()) {{ "
            f"{acc} = {acc} * {var_b}.weight{k}() + {var_a}.bias{k}() }}"
        )
    lines.append(f"    return {acc}.clampRange({var_a}.minVal(), {var_b}.maxVal())")
    return "\n".join(lines)


LANG_CASES = [
    (
        "rust",
        "crates/demo/src/lib.rs",
        f"pub fn compute_alpha(lhs: &State, rhs: &State) -> i64 {{\n{_rust_body('lhs', 'rhs', 'total')}\n}}\n",
        f"\npub fn compute_beta(p1: &State, p2: &State) -> i64 {{\n{_rust_body('p1', 'p2', 'result_val')}\n}}\n",
    ),
    (
        "python",
        "pkg/calc.py",
        f"def compute_alpha(lhs, rhs):\n{_python_body('lhs', 'rhs', 'total')}\n",
        f"\ndef compute_beta(renamed_x, renamed_y):\n{_python_body('renamed_x', 'renamed_y', 'accum_out')}\n",
    ),
    (
        "cpp",
        "src/calc.cpp",
        f"long compute_alpha(State lhs, State rhs) {{\n{_cpp_body('lhs', 'rhs', 'total')}\n}}\n",
        f"\nlong compute_beta(State p1, State p2) {{\n{_cpp_body('p1', 'p2', 'sum_val')}\n}}\n",
    ),
    (
        "csharp",
        "App/Calc.cs",
        f"namespace App {{\npublic class Calc {{\n    public long ComputeAlpha(State lhs, State rhs) {{\n{_csharp_body('lhs', 'rhs', 'total')}\n    }}\n",
        f"    public long ComputeBeta(State xArg, State yArg) {{\n{_csharp_body('xArg', 'yArg', 'accumVal')}\n    }}\n}}\n}}\n",
    ),
    (
        "jsts",
        "web/calc.ts",
        f"export function computeAlpha(lhs: State, rhs: State): number {{\n{_jsts_body('lhs', 'rhs', 'total')}\n}}\n",
        f"\nexport const computeBeta = (arg1: State, arg2: State): number => {{\n{_jsts_body('arg1', 'arg2', 'finalSum')}\n}};\n",
    ),
    (
        "swift",
        "Sources/Core/Calc.swift",
        f"func computeAlpha(lhs: State, rhs: State) -> Int {{\n{_swift_body('lhs', 'rhs', 'total')}\n}}\n",
        f"\nfunc computeBeta(first: State, second: State) -> Int {{\n{_swift_body('first', 'second', 'outSum')}\n}}\n",
    ),
    (
        "kotlin",
        "app/Calc.kt",
        f"package app.core\nfun computeAlpha(lhs: State, rhs: State): Long {{\n{_kotlin_body('lhs', 'rhs', 'total')}\n}}\n",
        f"\nfun computeBeta(first: State, second: State): Long {{\n{_kotlin_body('first', 'second', 'outSum')}\n}}\n",
    ),
]


@pytest.mark.parametrize("lang_label,rel_path,initial_src,clone_suffix", LANG_CASES)
def test_clone_detection_resists_local_renaming(
    lang_label: str, rel_path: str, initial_src: str, clone_suffix: str, capsys
) -> None:
    """Injects a renamed-variable clone in each language and verifies `goodfence-clone-new` HARD FAIL."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        base_src = initial_src + ("}\n}\n" if lang_label == "csharp" else "")
        git_init_and_commit(root, {rel_path: base_src})
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "add baseline")

        rc_clean, data_clean = run_check_json(root, "--base", "HEAD", capsys=capsys)
        assert rc_clean == 0, f"{lang_label} clean baseline failed: {data_clean}"

        mutated = initial_src + clone_suffix
        (root / rel_path).write_text(mutated, encoding="utf-8")
        rc_mut, data_mut = run_check_json(root, "--base", "HEAD", capsys=capsys)
        assert rc_mut == 1, f"{lang_label} clone mutant escaped: {data_mut}"
        rules = {f["rule"] for f in data_mut["findings"]}
        assert "goodfence-clone-new" in rules, f"{lang_label} expected goodfence-clone-new, got {rules}"
