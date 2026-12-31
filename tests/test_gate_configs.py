"""Tests for Goodfence v0.16.0 Feature #2: CI-gate analysis, canonical linter slices, and Python==Rust parity."""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess
import tomllib

import pytest

from goodfence import impact
from goodfence.config import CiConfig, GoodfenceConfig, parse_config
from goodfence.gate_configs import (
    RULE_BYPASS, RULE_MIXED, RULE_PARSE, RULE_REMOVED, RULE_REQUIRED,
    canonical_linter_slice_hash, evaluate_gate_configs, load_and_evaluate_gate_configs,
)
from goodfence.model import Finding
from goodfence.policy import evaluate_policy_check
from goodfence.sarif import build_sarif_log
from goodfence.waivers import NON_WAIVABLE_RULES, load_and_check_waivers
from goodfence.yaml_subset import MAX_YAML_BYTES, YamlError, parse_yaml_subset
from tests._kit import git_commit_all, git_init_and_commit, git_run

REPO_ROOT = Path(__file__).resolve().parents[1]
RUST_BIN = REPO_ROOT / "rust" / "target" / "debug" / "goodfence"

BASE_WF = """\
name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: Run tests
        run: |
          set -euo pipefail
          pytest -q
      - name: Run clippy
        run: cargo clippy -- -D warnings
"""


# GitHub refuses the whole file for the name of an event that it does not know, and it compares the case.
WRONG_CASE_EVENTS = ("Push", "[Pull_Request]", "[push, PULL_REQUEST]", "\n  Push:\n    branches: [main]", "Workflow_Dispatch")


def _rules(findings: list[Finding]) -> set[str]:
    return {f.rule for f in findings}


def _seed_team_repo(repo: Path, files: dict[str, str], extra_cfg: str = "") -> None:
    cfg = 'schema = 1\nmode = "team"\ntarget = "main"\n' + extra_cfg
    bl = 'schema = 1\ndetector = "goodfence/2"\n[suppressions]\n'
    git_init_and_commit(repo, {".goodfence/config.toml": cfg, ".goodfence/baseline.toml": bl, **files})
    git_run(repo, "checkout", "-b", "topic")


def _write_and_commit(repo: Path, updates: dict[str, str | None], msg: str = "topic change") -> None:
    for rel, content in updates.items():
        target = repo / rel
        if content is None:
            target.unlink()
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
    git_commit_all(repo, msg)


# --- 1. Strict Fail-Closed YAML Subset Parser ---

@pytest.mark.parametrize(
    ("text", "expected_cause"),
    [
        ("a: &anc\n  k: 1\n", "yaml-anchor"),
        ("a: *anc\n", "yaml-alias"),
        ("a:\n  <<: foo\n", "yaml-merge-key"),
        ("a: !custom foo\n", "yaml-tag"),
        ("a: 1\na: 2\n", "yaml-duplicate-key"),
        ("a: {x: 1, x: 2}\n", "yaml-duplicate-key"),
        ("a:\n\tb: 1\n", "yaml-tab-indent"),
        ("a: 1\n---\nb: 2\n", "yaml-multi-doc"),
        ("---\n---\na: 1\n", "yaml-multi-doc"),
        ("--- {a: 1}\n", "yaml-syntax"),
        ("a: |#notacomment\n  x\n", "yaml-syntax"),
        ('a: "\\uD800"\n', "yaml-syntax"),
        ('a: "\\u00_1"\n', "yaml-syntax"),
        ('a: "\\x+1"\n', "yaml-syntax"),
        ('a: "foo\n\tbar"\n', "yaml-tab-indent"),
    ],
)
def test_yaml_subset_rejects_forbidden_constructs(text: str, expected_cause: str) -> None:
    with pytest.raises(YamlError) as exc_info:
        parse_yaml_subset(text.encode("utf-8"))
    assert exc_info.value.cause == expected_cause


def test_yaml_subset_limits_folding_and_line_numbers() -> None:
    with pytest.raises(YamlError) as exc_sz:
        parse_yaml_subset(b"a: 1\n" + (b"#" * (MAX_YAML_BYTES + 1)))
    assert exc_sz.value.cause == "yaml-size-limit"
    with pytest.raises(YamlError) as exc_nul:
        parse_yaml_subset(b"a: \x00\n")
    assert exc_nul.value.cause == "yaml-encoding"
    with pytest.raises(YamlError) as exc_cr:
        parse_yaml_subset(b"a: 1\rb: 2\n")
    assert exc_cr.value.cause == "yaml-encoding"
    with pytest.raises(YamlError) as exc_nest:
        parse_yaml_subset(("[" * 70 + "]" * 70).encode("utf-8"))
    assert exc_nest.value.cause == "yaml-nesting"

    # Folding, chomping, sequence block scalar, and escaped-newline physical line mapping
    assert parse_yaml_subset(b'a: "cargo\n  test"\n').get("a").scalar == "cargo test"
    assert parse_yaml_subset(b"a: >\n  one\n\n  two\n").get("a").scalar == "one\ntwo\n"
    assert parse_yaml_subset(b"a: |+\n  one\n").get("a").scalar == "one\n"
    assert parse_yaml_subset(b"a: |\n  one").get("a").scalar == "one"
    assert parse_yaml_subset(b"a:\n  - |\n    hello\n").get("a").items[0].scalar == "hello\n"
    esc_n = parse_yaml_subset(b'a: "one\\ntwo"\n').get("a")
    assert esc_n.scalar == "one\ntwo" and esc_n.map_line(2) == 1

    wf = (
        "on: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - name: literal\n        run: |\n\n          echo ok\n          pytest || true\n"
        "      - name: folded\n        run: >-\n          cargo\n          test\n"
    )
    f, _ = evaluate_gate_configs({}, {".github/workflows/ci.yml": wf.encode()}, {".github/workflows/ci.yml"}, GoodfenceConfig())
    assert [(x.rule, x.line, x.symbol) for x in f] == [(RULE_BYPASS, 10, "or-noop:pytest")]


# --- 2. Workflow Seeded Bypass Controls, Typed Validation, & Shell Hardening ---

def test_workflow_seeded_bypasses_and_shell_hardening() -> None:
    cfg = GoodfenceConfig()
    base = {".github/workflows/ci.yml": BASE_WF.encode()}

    # continue-on-error: true vs constant-false ${{ false }}
    coe_wf = BASE_WF.replace("      - name: Run tests\n", "      - name: Run tests\n        continue-on-error: true\n")
    f, _ = evaluate_gate_configs(base, {".github/workflows/ci.yml": coe_wf.encode()}, {".github/workflows/ci.yml"}, cfg)
    assert [(x.rule, x.line, x.symbol) for x in f] == [(RULE_BYPASS, 8, "continue-on-error:pytest")]
    coe_false = BASE_WF.replace("      - name: Run tests\n", "      - name: Run tests\n        continue-on-error: ${{ false }}\n")
    f, _ = evaluate_gate_configs(base, {".github/workflows/ci.yml": coe_false.encode()}, {".github/workflows/ci.yml"}, cfg)
    assert f == []

    # Expanded falsy if: variants
    for expr in ("false", "${{ false }}", '""', "null", "~", "0", "0.0", "${{ '' }}", "${{ null }}", "${{ ! true }}", "${{ (false) }}", "${{ false && true }}"):
        if_wf = BASE_WF.replace("      - name: Run tests\n", f"      - name: Run tests\n        if: {expr}\n")
        f, _ = evaluate_gate_configs(base, {".github/workflows/ci.yml": if_wf.encode()}, {".github/workflows/ci.yml"}, cfg)
        assert [(x.rule, x.line, x.symbol) for x in f] == [(RULE_BYPASS, 8, "if-false:pytest")], expr

    # Deleted clippy step -> goodfence-ci-gate-removed
    del_wf = BASE_WF.split("      - name: Run clippy")[0]
    f, _ = evaluate_gate_configs(base, {".github/workflows/ci.yml": del_wf.encode()}, {".github/workflows/ci.yml"}, cfg)
    assert [(x.rule, x.symbol) for x in f] == [(RULE_REMOVED, "workflow-gate:cargo clippy")]

    # Typed structure failures: non-scalar jobs/run/shell/continue-on-error/if
    for bad_wf in (
        "on: [push]\njobs: [1]\n",
        "on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: [pytest]\n",
        "on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - shell: null\n        run: pytest\n",
        "on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - continue-on-error: [true]\n        run: pytest\n",
        "on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - if: [false]\n        run: pytest\n",
    ):
        f, _ = evaluate_gate_configs({}, {".github/workflows/w.yml": bad_wf.encode()}, {".github/workflows/w.yml"}, cfg)
        assert any(x.rule == RULE_PARSE and x.symbol == "workflow-invalid-structure" for x in f), bad_wf

    # Dynamic command verb (wrappers, bash -c, partial prefix, pwsh backslash) + no-op shell templates
    for dyn_run, sh_line in (
        ("${{ inputs.cmd }} tests/", ""),
        ("env -i ${{ inputs.cmd }}", ""),
        ("timeout 60 ${{ inputs.cmd }}", ""),
        ('bash -c "${{ inputs.cmd }}"', ""),
        ("p${{ inputs.x }} tests/", ""),
        ('$p = "C:\\foo\\"\n${{ inputs.cmd }}', "        shell: pwsh\n"),
    ):
        wf = (
            "on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - "
            + (f"{sh_line.strip()}\n        " if sh_line else "")
            + "run: |\n          "
            + dyn_run.replace("\n", "\n          ")
            + "\n"
        )
        f, _ = evaluate_gate_configs({}, {".github/workflows/w.yml": wf.encode()}, {".github/workflows/w.yml"}, cfg)
        assert any(x.rule == RULE_PARSE and x.symbol == "workflow-dynamic-command" for x in f), dyn_run

    for bad_sh in ("my-wrapper {0}", "bash -c true {0}", "bash -n {0}", "bash -o noexec {0}"):
        wf = f"on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - shell: {bad_sh}\n        run: pytest\n"
        f, _ = evaluate_gate_configs({}, {".github/workflows/w.yml": wf.encode()}, {".github/workflows/w.yml"}, cfg)
        assert [(x.rule, x.symbol) for x in f] == [(RULE_PARSE, "workflow-unknown-shell")], bad_sh

    # Dynamic runs-on: ${{ matrix.os }} scans both shell and pwsh
    dyn_os = "on: [push]\njobs:\n  w:\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: Invoke-Pester -ErrorAction SilentlyContinue\n"
    f, _ = evaluate_gate_configs({}, {".github/workflows/w.yml": dyn_os.encode()}, {".github/workflows/w.yml"}, cfg)
    assert [(x.rule, x.line) for x in f] == [(RULE_BYPASS, 6)]

    # Dynamic uses & YAML anchor
    for wf_txt, exp in (
        ("on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ${{ inputs.action }}\n", "workflow-dynamic-uses"),
        ("defaults: &d\n  run:\n    shell: bash\n", "yaml-anchor"),
    ):
        f, _ = evaluate_gate_configs({}, {".github/workflows/w.yml": wf_txt.encode()}, {".github/workflows/w.yml"}, cfg)
        assert [(x.rule, x.symbol) for x in f] == [(RULE_PARSE, exp)]


# --- 3. package.json, Makefile/justfile, and Canonical Linter-Config Slices ---

def test_package_json_makefile_justfile_and_slices() -> None:
    cfg = GoodfenceConfig()

    # package.json: direct + sh -c passWithNoTests, line reporting on same line, strict malformed/dup checks
    pkg_base = b'{"name":"app","scripts":{"test":"jest","lint":"eslint ."}}\n'
    pkg_shc = b'{\n  "name": "app",\n  "scripts": { "test": "sh -c \'jest --passWithNoTests\'", "lint": "eslint ." }\n}\n'
    f, _ = evaluate_gate_configs({"package.json": pkg_base}, {"package.json": pkg_shc}, {"package.json"}, cfg)
    assert [(x.rule, x.line, x.symbol) for x in f] == [(RULE_BYPASS, 3, "pass-with-no-tests:jest")]

    for bad_pkg, cause in (
        (b'{"scripts": null}\n', "package-json-malformed"),
        (b'{"scripts": {"test": "jest", "e2e": ["bad"]}}\n', "package-json-malformed"),
        (b'{"name": "a", "name": "b"}\n', "package-json-duplicate-key"),
        (b'{"x": NaN, "scripts": {"test": "jest"}}\n', "package-json-malformed"),
        (b'{"scripts": {"test": "\\uD800"}}\n', "package-json-malformed"),
    ):
        f, _ = evaluate_gate_configs({}, {"package.json": bad_pkg}, {"package.json"}, cfg)
        assert [(x.rule, x.symbol) for x in f] == [(RULE_PARSE, cause)], bad_pkg

    # Makefile: ifeq preserves target, .IGNORE flags gate target, -sh -c unwraps, -rm -f allowed
    mk_ifeq = b"test:\nifeq ($(CI),1)\n\tpytest -q\nendif\n"
    f, _ = evaluate_gate_configs({"Makefile": mk_ifeq}, {"Makefile": b"test:\n\techo ok\n"}, {"Makefile"}, cfg)
    assert [(x.rule, x.symbol) for x in f] == [(RULE_REMOVED, "make-target:test")]

    mk_base = b"test:\n\tpytest -q\n"
    f, _ = evaluate_gate_configs({"Makefile": mk_base}, {"Makefile": b".IGNORE: test\ntest:\n\tpytest -q\n"}, {"Makefile"}, cfg)
    assert [(x.rule, x.symbol) for x in f] == [(RULE_BYPASS, "make-ignore-error:pytest")]

    f, _ = evaluate_gate_configs({"Makefile": mk_base}, {"Makefile": b'test:\n\t-sh -c "ruff check ."\n'}, {"Makefile"}, cfg)
    assert [(x.rule, x.symbol) for x in f] == [(RULE_BYPASS, "make-ignore-error:ruff")]

    # justfile: default parameter values, set shell pwsh, shebang pwsh, malformed header no crash
    jf_def = b'lint flags="":\n  -ruff check {{flags}}\n'
    f, _ = evaluate_gate_configs({}, {"justfile": jf_def}, {"justfile"}, cfg)
    assert [(x.rule, x.symbol) for x in f] == [(RULE_BYPASS, "make-ignore-error:ruff")]
    jf_pwsh = b'set shell := ["pwsh", "-c"]\ntest:\n  Invoke-Pester -ErrorAction SilentlyContinue\n'
    f, _ = evaluate_gate_configs({}, {"justfile": jf_pwsh}, {"justfile"}, cfg)
    assert _rules(f) == {RULE_BYPASS}
    jf_shebang = b"test:\n  #!/usr/bin/env pwsh\n  Invoke-Pester -ErrorAction SilentlyContinue\n"
    f, _ = evaluate_gate_configs({}, {"justfile": jf_shebang}, {"justfile"}, cfg)
    assert _rules(f) == {RULE_BYPASS}
    f, _ = evaluate_gate_configs({}, {"justfile": b"@:\n  echo hi\n"}, {"justfile"}, cfg)
    assert f == []

    # tsconfig: includes extends/files/include/exclude and rejects non-object compilerOptions
    ts_base = b'{"compilerOptions": {"strict": true}, "include": ["src/**"]}\n'
    for ts_mod in (
        b'{"compilerOptions": {"strict": true}, "include": []}\n',
        b'{"compilerOptions": {"strict": true}, "include": ["src/**"], "exclude": ["src/**"]}\n',
        b'{"extends": "./loose.json", "compilerOptions": {"strict": true}, "include": ["src/**"]}\n',
    ):
        assert canonical_linter_slice_hash("tsconfig.json", ts_base) != canonical_linter_slice_hash("tsconfig.json", ts_mod)
    assert canonical_linter_slice_hash("tsconfig.json", b'{"compilerOptions": "bad"}')[1] == "config-slice-malformed-json"

    # YAML ESLint scalar typing & empty scalar parity
    assert canonical_linter_slice_hash(".eslintrc.yml", b"rules:\n  no-eval: 2\n") != canonical_linter_slice_hash(".eslintrc.yml", b'rules:\n  no-eval: "2"\n')
    assert canonical_linter_slice_hash(".eslintrc.yml", b"''\n") == (None, None)
    assert canonical_linter_slice_hash(".eslintrc", b"rules:\n  no-eval: 2\n")[0] is not None


# --- 4. Negative Controls, Self-Dogfooding, Worktree Symlinks, & [ci.required] ---

def test_negative_controls_self_dogfood_and_required(tmp_path: Path) -> None:
    cfg = GoodfenceConfig()
    # Real self-dogfooding + MF-04 PowerShell fixture rename control on ci.yml
    real_files: dict[str, bytes] = {
        p.relative_to(REPO_ROOT).as_posix(): p.read_bytes()
        for p in sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))
    }
    real_files["pyproject.toml"] = (REPO_ROOT / "pyproject.toml").read_bytes()
    real_files["rust/Cargo.toml"] = (REPO_ROOT / "rust" / "Cargo.toml").read_bytes()
    f, n = evaluate_gate_configs(real_files, real_files, set(real_files), cfg)
    assert f == [] and n == []
    renamed_ci = real_files[".github/workflows/ci.yml"].replace(b"test_demo.py", b"sample_demo.py")
    f_ren, _ = evaluate_gate_configs(real_files, {**real_files, ".github/workflows/ci.yml": renamed_ci}, {".github/workflows/ci.yml"}, cfg)
    assert f_ren == []

    # Required commands: reject non-executable / dry-run / manual-only, accept symmetric forms
    cfg_req = GoodfenceConfig(ci=CiConfig(required_commands=("pytest", "cargo test", "goodfence")))
    assert evaluate_gate_configs(real_files, real_files, set(), cfg_req)[0] == []

    for fake_wf in (
        "on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          cat <<EOF\n          pytest\n          EOF\n",
        "on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          unused() { pytest; }\n          echo done\n",
        "on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: if false; then pytest; fi\n",
        "on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest --version\n",
        "on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest --collect-only\n",
        "on: [workflow_dispatch]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
        *(f"on: {on}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n" for on in WRONG_CASE_EVENTS),
    ):
        f_fake, _ = evaluate_gate_configs({}, {".github/workflows/ci.yml": fake_wf.encode()}, set(), GoodfenceConfig(ci=CiConfig(required_commands=("pytest",))))
        assert [(x.rule, x.symbol) for x in f_fake] == [(RULE_REQUIRED, "ci-required:pytest")], fake_wf

    for req_cmd, run_cmd in (
        ("python -m pytest", "python -m pytest"),
        ("uv run pytest", "uv run --locked pytest"),
        ("pytest -q", "pytest -q"),
        ("npm run lint", "npm run lint"),
    ):
        wf = f"on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {run_cmd}\n"
        f_ok, _ = evaluate_gate_configs({}, {".github/workflows/ci.yml": wf.encode()}, set(), GoodfenceConfig(ci=CiConfig(required_commands=(req_cmd,))))
        assert f_ok == [], (req_cmd, run_cmd)

    # Config validation: contradictory workflows=false + required_commands, and dual required_commands
    assert parse_config('schema = 1\n[ci]\nworkflows = false\nrequired_commands = ["pytest"]\n')[1] is not None
    assert parse_config('schema = 1\n[ci]\nrequired_commands = []\n[ci.required]\nrequired_commands = ["pytest"]\n')[1] is not None

    # Worktree ancestor symlinks (.github and .github/workflows) fail closed
    for link_rel in (".github", ".github/workflows"):
        repo = tmp_path / f"wt_{link_rel.replace('/', '_')}"
        _seed_team_repo(repo, {".github/workflows/ci.yml": BASE_WF})
        target_p = repo / link_rel
        shutil.rmtree(target_p)
        outside = tmp_path / f"ext_{link_rel.replace('/', '_')}"
        outside.mkdir()
        target_p.symlink_to(outside)
        head_oid = git_run(repo, "rev-parse", "main").stdout.strip()
        f_sym, _, err = load_and_evaluate_gate_configs(repo, head_oid, None, set(), cfg)
        assert err is None and [(x.rule, x.file, x.symbol) for x in f_sym] == [(RULE_PARSE, link_rel, "gate-config-symlink")]

    # Non-waivable registry, SARIF, impact
    assert {RULE_REMOVED, RULE_REQUIRED} <= NON_WAIVABLE_RULES
    assert RULE_REMOVED in impact.RULES and RULE_REQUIRED in impact.RULES
    waivers_toml = (
        f'[[waiver]]\nid = "W-1"\nrule = "{RULE_REMOVED}"\nreason = "try"\nexpires = "2099-01-01"\n'
        f'[[waiver]]\nid = "W-2"\nrule = "{RULE_REQUIRED}"\nreason = "try"\nexpires = "2099-01-01"\n'
    )
    active, w_errs = load_and_check_waivers(waivers_toml, as_of=datetime.date(2026, 12, 20))
    assert active == [] and {e.actual for e in w_errs} == {RULE_REMOVED, RULE_REQUIRED}
    sarif = build_sarif_log([
        Finding("HARD FAIL", RULE_REMOVED, ".github/workflows/ci.yml", 1, "workflow-gate:pytest", ">= 1", "0"),
        Finding("HARD FAIL", RULE_REQUIRED, ".github/workflows", 1, "ci-required:pytest", "active", "missing"),
    ])
    levels = {r["id"]: r["defaultConfiguration"]["level"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert levels == {RULE_REMOVED: "error", RULE_REQUIRED: "error"}


# --- 5. Mandatory Python == Rust Differential Parity Matrix ---

@pytest.fixture(scope="session")
def rust_exe(native_binary: Path | None) -> Path:
    if native_binary is None:
        pytest.skip(
            "native Rust binary not built (Python-only CI); set GOODFENCE_NATIVE_BIN or build "
            "`cargo build --manifest-path rust/Cargo.toml --bin goodfence` (reproducer: ASTRA-MC-02)"
        )
    return native_binary


_NATIVE_PARITY_RUNS = 0
_LINK = "it is a link, and goodfence follows none: put a copy of the file in its place, or remove it"
# Where the native program answers otherwise by decision, this is its whole answer.
_NATIVE_ROWS = {
    # It reads anchors, so what is wrong is that the file is no workflow.
    "wf_base_anchor_del": [("HARD FAIL", RULE_PARSE, ".github/workflows/bad.yml", 1, "baseline:workflow-invalid-structure")],
    # Changed settings of a linter stop also in a pull request of their own.
    "pyproject_isolated_notice": [("HARD FAIL", RULE_MIXED, "pyproject.toml", 1, "linter-config-slice")],
    # A link in place of a checked file is a finding and does not end the check.
    ".github/workflows/extra.yml": [("HARD FAIL", "goodfence-entry-unreadable", ".github/workflows/extra.yml", 1, _LINK)],
    "tsconfig.json": [
        ("HARD FAIL", "goodfence-entry-unreadable", "tsconfig.json", 1, _LINK),
        ("HARD FAIL", RULE_MIXED, "tsconfig.json", 1, "linter-config-slice"),
    ],
}


def _run_both(
    repo: Path, rust_exe: Path, *, expect_fatal: bool = False, native_rows: list[tuple[str, str, str, int, str]] | None = None,
) -> tuple[list[tuple[str, str, str, int, str]], list[str]]:
    """Python and the native program answer alike, unless `native_rows` has the answer of the latter."""
    global _NATIVE_PARITY_RUNS
    _NATIVE_PARITY_RUNS += 1
    py_out = evaluate_policy_check(repo, None, target_ref="main", ci_mode=True)
    state_dir = repo.parent / f"gf-state-{repo.name}"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    env = {**os.environ, "GOODFENCE_STATE_DIR": str(state_dir), "XDG_STATE_HOME": str(state_dir)}
    proc = subprocess.run(
        [str(rust_exe), "check", "--ci", "--json", "--root", str(repo), "--target", "main"],
        capture_output=True, text=True, check=False, env=env,
    )
    if expect_fatal:
        assert py_out.fatal_error is not None, "expected Python fatal error"
    if expect_fatal and native_rows is None:
        assert proc.returncode == 2, f"expected Rust exit 2, got {proc.returncode}: {proc.stdout} {proc.stderr}"
        return [], []
    assert expect_fatal or py_out.fatal_error is None, py_out.fatal_error
    assert proc.returncode in (0, 1), proc.stderr
    py_rows = sorted((f.severity, f.rule, f.file, f.line, f.symbol) for f in py_out.findings)
    rs_doc = json.loads(proc.stdout)
    rs_rows = sorted((f["severity"], f["rule"], f["file"], f["line"], f["symbol"]) for f in rs_doc["findings"])
    py_notices = sorted(py_out.notices)
    rs_notices = sorted(rs_doc.get("notices", []))
    if native_rows is not None:
        assert (proc.returncode, rs_rows, rs_notices) == (1, native_rows, []), proc.stdout
        return py_rows, py_notices
    assert py_rows == rs_rows, f"Python != Rust findings:\nPY={py_rows}\nRS={rs_rows}"
    assert py_notices == rs_notices, f"Python != Rust notices:\nPY={py_notices}\nRS={rs_notices}"
    assert (not any(r[0] == "HARD FAIL" for r in py_rows)) == (proc.returncode == 0)
    return py_rows, py_notices


@pytest.mark.parametrize(
    ("name", "base_files", "extra_cfg", "updates", "expected_rules"),
    [
        ("wf_coe", {".github/workflows/ci.yml": BASE_WF}, "", {".github/workflows/ci.yml": BASE_WF.replace("      - name: Run tests\n", "      - name: Run tests\n        continue-on-error: true\n")}, {RULE_BYPASS}),
        ("wf_coe_false_ok", {".github/workflows/ci.yml": BASE_WF}, "", {".github/workflows/ci.yml": BASE_WF.replace("      - name: Run tests\n", "      - name: Run tests\n        continue-on-error: ${{ false }}\n")}, set()),
        ("wf_if_false_expr", {".github/workflows/ci.yml": BASE_WF}, "", {".github/workflows/ci.yml": BASE_WF.replace("      - name: Run tests\n", "      - name: Run tests\n        if: ${{ ! true }}\n")}, {RULE_BYPASS}),
        ("wf_if_unicode_eq_ok", {".github/workflows/ci.yml": BASE_WF}, "", {".github/workflows/ci.yml": BASE_WF.replace("      - name: Run tests\n", "      - name: Run tests\n        if: \"${{ 'é' == 'É' }}\"\n")}, set()),
        ("wf_yaml_dash_tab_reject", {".github/workflows/ci.yml": BASE_WF}, "", {".github/workflows/tab.yml": "on: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n    -\trun: pytest || true\n"}, {RULE_PARSE}),
        ("wf_deleted_clippy", {".github/workflows/ci.yml": BASE_WF}, "", {".github/workflows/ci.yml": BASE_WF.split("      - name: Run clippy")[0]}, {RULE_REMOVED}),
        ("wf_split_move_ok", {".github/workflows/ci.yml": BASE_WF}, "", {".github/workflows/ci.yml": "on: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest -q\n", ".github/workflows/clippy.yml": "on: [push]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo clippy -- -D warnings\n"}, set()),
        ("wf_dyn_cmd_env_i", {".github/workflows/ci.yml": BASE_WF}, "", {".github/workflows/ci.yml": BASE_WF + "      - run: env -i ${{ inputs.cmd }}\n"}, {RULE_PARSE}),
        ("wf_noop_shell_tmpl", {".github/workflows/ci.yml": BASE_WF}, "", {".github/workflows/ci.yml": BASE_WF + "      - shell: bash -c true {0}\n        run: pytest\n"}, {RULE_PARSE}),
        ("wf_matrix_os_pwsh", {".github/workflows/ci.yml": BASE_WF}, "", {".github/workflows/w.yml": "on: [push]\njobs:\n  w:\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: Invoke-Pester -ErrorAction SilentlyContinue\n"}, {RULE_BYPASS}),
        ("wf_base_anchor_del", {".github/workflows/bad.yml": "a: &x\n  b: 1\n"}, "", {".github/workflows/bad.yml": None}, {RULE_PARSE}),
        ("pkg_sh_c_bypass", {"package.json": '{"name":"x","scripts":{"test":"jest"}}\n'}, "", {"package.json": '{"name":"x","scripts":{"test":"sh -c \'jest --passWithNoTests\'"}}\n'}, {RULE_BYPASS}),
        ("pkg_deep_dup_key", {"package.json": '{"name":"x","scripts":{"test":"jest"}}\n'}, "", {"package.json": '{"a":' * 70 + '{"k":1,"k":2}' + '}' * 70 + '\n'}, {RULE_PARSE}),
        ("pkg_base_bad_del", {"package.json": '{"scripts": '}, "", {"package.json": None}, {RULE_PARSE}),
        ("mk_ifeq_and_ignore", {"Makefile": "test:\nifeq ($(CI),1)\n\tpytest -q\nendif\n"}, "", {"Makefile": ".IGNORE: test\ntest:\nifeq ($(CI),1)\n\tpytest -q\nendif\n"}, {RULE_BYPASS}),
        ("just_default_arg_pwsh", {"justfile": 'set shell := ["pwsh", "-c"]\nlint flags="":\n  Invoke-Pester\n'}, "", {"justfile": 'set shell := ["pwsh", "-c"]\nlint flags="":\n  Invoke-Pester -ErrorAction SilentlyContinue\n'}, {RULE_BYPASS}),
        ("tsconfig_include_mixed", {"tsconfig.json": '{"compilerOptions":{"strict":true},"include":["src/**"]}\n', "src/a.ts": "export const a = 1;\n"}, "", {"tsconfig.json": '{"compilerOptions":{"strict":true},"include":[]}\n', "src/a.ts": "export const a = 2;\n"}, {RULE_MIXED}),
        ("pyproject_isolated_notice", {"pyproject.toml": '[project]\nname="a"\n[tool.ruff.lint]\nselect=["E"]\n'}, "", {"pyproject.toml": '[project]\nname="a"\n[tool.ruff.lint]\nselect=["E","F"]\n'}, set()),
        ("pyproject_base_bad_del", {"pyproject.toml": "[tool.ruff\n"}, "", {"pyproject.toml": None}, {RULE_PARSE}),
        ("eslint_empty_scalar", {".eslintrc.yml": "rules:\n  no-eval: 2\n", "src/a.js": "export const a = 1;\n"}, "", {".eslintrc.yml": "''\n", "src/a.js": "export const a = 2;\n"}, {RULE_MIXED}),
        ("ci_req_if_false_miss", {".github/workflows/ci.yml": "on: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: if false; then pytest; fi\n"}, '[ci.required]\nrequired_commands = ["pytest"]\n', {"README.md": "hi\n"}, {RULE_REQUIRED}),
        ("proposal_exclude_github_mixed", {".github/workflows/ci.yml": BASE_WF}, "", {".goodfence/config.toml": 'schema = 1\nmode = "team"\ntarget = "main"\nexclude_dirs = [".git", ".github"]\n', ".github/workflows/ci.yml": BASE_WF.replace("      - name: Run tests\n", "      - name: Run tests\n        continue-on-error: true\n")}, {RULE_BYPASS, RULE_MIXED}),
        ("proposal_vendor_globs_reeval", {"vendor_cfg/Makefile": "test:\n\tpytest -q\n"}, 'vendor_globs = ["vendor_cfg/**"]\n', {".goodfence/config.toml": 'schema = 1\nmode = "team"\ntarget = "main"\nvendor_globs = []\n', "vendor_cfg/Makefile": "test:\n\t-pytest -q\n"}, {RULE_BYPASS}),
    ],
)
def test_python_rust_differential_parity(
    tmp_path: Path, rust_exe: Path, name: str, base_files: dict[str, str], extra_cfg: str,
    updates: dict[str, str | None], expected_rules: set[str],
) -> None:
    repo = tmp_path / name
    _seed_team_repo(repo, base_files, extra_cfg=extra_cfg)
    _write_and_commit(repo, updates)
    rows, notices = _run_both(repo, rust_exe, native_rows=_NATIVE_ROWS.get(name))
    assert {r[1] for r in rows} == expected_rules
    if name == "pyproject_isolated_notice":
        assert any("OWNER REVIEW REQUIRED" in n and "pyproject.toml" in n for n in notices)


@pytest.mark.parametrize(
    ("name", "bad_cfg"),
    [
        ("ci_dual_empty", 'schema = 1\nmode = "team"\ntarget = "main"\n[ci]\nrequired_commands = []\n[ci.required]\nrequired_commands = ["pytest"]\n'),
        ("ci_contradictory", 'schema = 1\nmode = "team"\ntarget = "main"\n[ci]\nworkflows = false\nrequired_commands = ["pytest"]\n'),
        ("oracle_empty_string", 'schema = 1\nmode = "team"\ntarget = "main"\n[tests.integrity]\noracle_globs = [""]\n'),
        ("oracle_empty_and_bad", 'schema = 1\nmode = "team"\ntarget = "main"\n[tests.integrity]\noracle_globs = ["", "bad//glob"]\n'),
        ("oracle_upper_config_toml", 'schema = 1\nmode = "team"\ntarget = "main"\n[tests.integrity]\noracle_globs = [".goodfence/CONFIG.TOML"]\n'),
    ],
)
def test_ci_config_validation_parity(tmp_path: Path, rust_exe: Path, name: str, bad_cfg: str) -> None:
    repo = tmp_path / name
    _seed_team_repo(repo, {".github/workflows/ci.yml": BASE_WF})
    _write_and_commit(repo, {".goodfence/config.toml": bad_cfg})
    _run_both(repo, rust_exe, expect_fatal=True)


def test_tree_mode_symlink_parity(tmp_path: Path, rust_exe: Path) -> None:
    for rel in (".github/workflows/extra.yml", "tsconfig.json"):
        repo = tmp_path / f"sym_{rel.replace('/', '_').replace('.', '_')}"
        _seed_team_repo(repo, {".github/workflows/ci.yml": BASE_WF, "tsconfig.json": '{"compilerOptions":{"strict":true}}\n'})
        target = repo / rel
        if target.exists():
            target.unlink()
        target.symlink_to("README.md")
        git_commit_all(repo, "add symlink")
        _run_both(repo, rust_exe, expect_fatal=True, native_rows=_NATIVE_ROWS[rel])


def _assert_warm_cache_reuse(
    tmp_path: Path, rust_exe: Path, repo: Path, expected: list[tuple[str, str]], *, strict_no_rewrite: bool = False,
) -> None:
    cache_dir = tmp_path / f"cache-{repo.name}"
    nc_dir = tmp_path / f"nocache-{repo.name}"
    cache_dir.mkdir(mode=0o700)
    nc_dir.mkdir(mode=0o700)

    def run_rust(state_dir: Path, extra: list[str]) -> tuple[list[tuple[str, str]], str]:
        env = {k: v for k, v in os.environ.items() if k != "GOODFENCE_NO_CACHE"}
        env.update({"GOODFENCE_STATE_DIR": str(state_dir), "XDG_STATE_HOME": str(state_dir)})
        proc = subprocess.run(
            [str(rust_exe), "check", "--json", "--root", str(repo), "--target", "main", *extra],
            capture_output=True, text=True, check=False, env=env,
        )
        assert proc.returncode == 1, f"rc={proc.returncode} out={proc.stdout} err={proc.stderr}"
        doc = json.loads(proc.stdout)
        rows = sorted((f["rule"], f["file"]) for f in doc["findings"] if f["severity"] == "HARD FAIL")
        return rows, proc.stdout

    assert list(cache_dir.rglob("facts.idx")) == []
    cold, cold_out = run_rust(cache_dir, [])
    idx_files = sorted(cache_dir.rglob("facts.idx"))
    pack_files = sorted(cache_dir.rglob("facts.pack"))
    assert idx_files and pack_files, f"cold run did not create facts.idx/facts.pack in {cache_dir}"
    before_bytes = [(p, p.read_bytes()) for p in idx_files]
    before_stat = [(p, p.stat().st_ino, p.stat().st_mtime_ns, p.stat().st_size) for p in idx_files]
    warm, warm_out = run_rust(cache_dir, [])
    after_idx = sorted(cache_dir.rglob("facts.idx"))
    after_bytes = [(p, p.read_bytes()) for p in after_idx]
    assert after_bytes == before_bytes, "warm run changed facts.idx content/generation"
    if strict_no_rewrite:
        after_stat = [(p, p.stat().st_ino, p.stat().st_mtime_ns, p.stat().st_size) for p in after_idx]
        assert after_stat == before_stat, f"warm run rewrote non-gate cache: before={before_stat} after={after_stat}"
    no_cache, nc_out = run_rust(nc_dir, ["--no-cache"])
    assert list(nc_dir.rglob("facts.idx")) == [], f"--no-cache created cache files in {nc_dir}"
    assert cold == warm == no_cache == expected
    assert cold_out == warm_out == nc_out


def test_rust_warm_cache_eslint_equivalence(tmp_path: Path, rust_exe: Path) -> None:
    repo = tmp_path / "eslint_cache"
    _seed_team_repo(repo, {
        "eslint.config.js": 'export default [{ rules: { "no-eval": "error" } }];\n',
        "src/a.js": "export const x = 1;\n",
    })
    _write_and_commit(repo, {
        "eslint.config.js": 'export default [{ rules: { "no-eval": "off" } }];\n',
        "src/a.js": "export const x = 2;\n",
    })
    git_run(repo, "gc", "--prune=now")
    _assert_warm_cache_reuse(tmp_path, rust_exe, repo, [(RULE_MIXED, "eslint.config.js")])


def test_rust_warm_cache_combined_integrity_and_gate_configs(tmp_path: Path, rust_exe: Path) -> None:
    repo = tmp_path / "combined_cache"
    _seed_team_repo(repo, {
        "eslint.config.js": 'export default [{ rules: { "no-eval": "error" } }];\n',
        "src/a.js": "export const x = 1;\n",
        "tests/test_a.py": "def test_ok(x):\n    assert x == 1\n",
    })
    _write_and_commit(repo, {
        "eslint.config.js": 'export default [{ rules: { "no-eval": "off" } }];\n',
        "src/a.js": "export const x = 2;\n",
        "tests/test_a.py": "def test_ok(x):\n    assert True\n",
    })
    git_run(repo, "gc", "--prune=now")
    _assert_warm_cache_reuse(tmp_path, rust_exe, repo, [
        (RULE_MIXED, "eslint.config.js"),
        ("goodfence-test-gutted", "tests/test_a.py"),
    ])


def test_rust_warm_cache_non_gate_zero_rewrite(tmp_path: Path, rust_exe: Path) -> None:
    repo = tmp_path / "nongate_cache"
    _seed_team_repo(repo, {
        "src/a.js": "export const x = 1;\n",
        "tests/test_a.py": "def test_ok(x):\n    assert x == 1\n",
    })
    _write_and_commit(repo, {
        "src/a.js": "export const x = 2;\n",
        "tests/test_a.py": "def test_ok(x):\n    assert True\n",
    })
    git_run(repo, "gc", "--prune=now")
    _assert_warm_cache_reuse(
        tmp_path, rust_exe, repo, [("goodfence-test-gutted", "tests/test_a.py")], strict_no_rewrite=True,
    )


def test_python_rust_parity_on_real_goodfence_files(tmp_path: Path, rust_exe: Path) -> None:
    repo = tmp_path / "dogfood"
    base_files = {
        ".github/workflows/ci.yml": (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"),
        "pyproject.toml": (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"),
        "rust/Cargo.toml": (REPO_ROOT / "rust" / "Cargo.toml").read_text(encoding="utf-8"),
        "src/demo.py": "def f(x):\n    return x + 1\n",
    }
    _seed_team_repo(repo, base_files, extra_cfg='[ci.required]\nrequired_commands = ["pytest", "cargo test", "goodfence"]\n')
    current_version = tomllib.loads(base_files["pyproject.toml"])["project"]["version"]
    major, minor, patch = current_version.split(".")
    next_version = f"{major}.{minor}.{int(patch) + 1}"
    bumped_pyproject = base_files["pyproject.toml"].replace(
        f'version = "{current_version}"', f'version = "{next_version}"', 1,
    )
    assert bumped_pyproject != base_files["pyproject.toml"]
    _write_and_commit(repo, {
        "pyproject.toml": bumped_pyproject,
        "src/demo.py": "def f(x):\n    return x + 2\n",
    })
    rows, notices = _run_both(repo, rust_exe)
    assert rows == [] and notices == []


def test_yaml_dash_tab_reports_tab_indent_error() -> None:
    with pytest.raises(YamlError) as exc:
        parse_yaml_subset(b"on: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n    -\trun: pytest\n")
    assert exc.value.cause == "yaml-tab-indent"


def test_native_parity_runs_executed(tmp_path: Path, rust_exe: Path) -> None:
    # Of tests that run side by side, another process may have made every other comparison.
    before = _NATIVE_PARITY_RUNS
    _seed_team_repo(tmp_path / "own", {".github/workflows/ci.yml": BASE_WF})
    _write_and_commit(tmp_path / "own", {"README.md": "hi\n"})
    _run_both(tmp_path / "own", rust_exe)
    assert _NATIVE_PARITY_RUNS == before + 1, "expected a native Rust parity run when the binary is available"
