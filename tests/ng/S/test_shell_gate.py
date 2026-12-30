"""Gate-bypass, O6 trap, known false negatives, reproducer law & linearity tests for Bash."""

from __future__ import annotations

import gc
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

import pytest

from goodfence.langs._script_common import Match, eval_arith_i64
from goodfence.langs.shell import scan
from goodfence.script_config import DEFAULT_SCRIPT_CONFIG, ScriptConfig

CASES_PATH = Path(__file__).with_name("shell_cases.json")
CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
ALL_CASES = CASES_DATA["cases"]


def _kinds(source: str, config: ScriptConfig = DEFAULT_SCRIPT_CONFIG) -> list[str]:
    facts = scan(source.encode("utf-8"), "scripts/s.sh", config, lambda _: Match.NONE)
    if facts.limit is not None:
        return [facts.limit.cause]
    out = {
        "warn:trap-err" if b.rule == "goodfence-gate-trap-warn" else b.kind
        for b in facts.bypasses
    }
    return sorted(out)


def test_case_inventory_counts() -> None:
    by_group: dict[str, int] = {}
    for c in ALL_CASES:
        g = str(c["group"])
        by_group[g] = by_group.get(g, 0) + 1
    assert by_group["bash_cases"] == 90
    assert by_group["r2_bash"] == 102
    assert by_group["known_false_negatives"] == 14
    assert by_group["i2_bash"] == 90


@pytest.mark.parametrize(
    "case",
    [c for c in ALL_CASES if c["group"] == "i2_bash"],
    ids=lambda c: c["id"],
)
def test_all_90_i2_bash_cases(case: dict[str, object]) -> None:
    assert _kinds(str(case["source"])) == case["expected_kinds"]


@pytest.mark.parametrize(
    "case",
    [c for c in ALL_CASES if c["group"] == "bash_cases"],
    ids=lambda c: c["id"],
)
def test_all_90_bash_cases(case: dict[str, object]) -> None:
    assert _kinds(str(case["source"])) == case["expected_kinds"]


@pytest.mark.parametrize(
    "case",
    [c for c in ALL_CASES if c["group"] == "r2_bash"],
    ids=lambda c: c["id"],
)
def test_all_102_r2_bash_cases(case: dict[str, object]) -> None:
    assert _kinds(str(case["source"])) == case["expected_kinds"]


@pytest.mark.parametrize(
    "case",
    [c for c in ALL_CASES if c["group"] == "known_false_negatives"],
    ids=lambda c: c["id"],
)
def test_documented_known_false_negatives(case: dict[str, object]) -> None:
    """Explicit documented false negatives from §1.6 & bash_cases.BOUND."""
    assert _kinds(str(case["source"])) == case["expected_kinds"]


def test_o6_trap_hard_vs_warn_rules() -> None:
    # Row 1: Action exits 0 on EXIT / 0 / ERR -> HARD trap
    for sig in ("EXIT", "0", "ERR"):
        facts = scan(f"trap 'exit 0' {sig}\npytest\n".encode(), "t.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert len(facts.bypasses) == 1
        assert facts.bypasses[0].rule == "goodfence-gate-bypass-added"
        assert facts.bypasses[0].kind == "trap"
        assert facts.bypasses[0].gate == "pytest"

    # Row 2: '', ':', 'true', or '-' on ERR clearing aborting ERR with errexit off and gate afterwards -> HARD trap
    for act in ("''", ":", "true", "-"):
        src = f"trap 'exit 1' ERR\ntrap {act} ERR\npytest\necho alive\n"
        facts = scan(src.encode(), "t.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert len(facts.bypasses) == 1
        assert facts.bypasses[0].rule == "goodfence-gate-bypass-added"
        assert facts.bypasses[0].kind == "trap"

    # Row 3: '', ':' or 'true' on ERR in any other case -> WARN goodfence-gate-trap-warn
    for act in ("''", ":", "true"):
        src = f"set -e\ntrap {act} ERR\npytest\n"
        facts = scan(src.encode(), "t.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert len(facts.bypasses) == 1
        assert facts.bypasses[0].rule == "goodfence-gate-trap-warn"
        assert facts.bypasses[0].kind == "trap"

    # Row 4: trap - ERR in any other case -> nothing
    facts = scan(b"set -e\ntrap - ERR\npytest\n", "t.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.bypasses == ()

    # Row 5: Only INT/TERM -> nothing
    facts = scan(b"trap 'exit 0' INT TERM\npytest\n", "t.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.bypasses == ()

    # Trap in a file with NO gate -> nothing
    facts = scan(b"trap 'exit 0' EXIT\necho hello\n", "t.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.bypasses == ()


def test_reproducer_comment_never_excuses_bypass_or_parse_limit() -> None:
    facts = scan(
        b"pytest || true # reproducer: issue-999\n",
        "ci.sh",
        DEFAULT_SCRIPT_CONFIG,
        lambda _: Match.NONE,
    )
    assert len(facts.bypasses) == 1
    assert facts.bypasses[0].rule == "goodfence-gate-bypass-added"
    assert facts.bypasses[0].kind == "or-noop"
    assert facts.bypasses[0].gate == "pytest"
    assert facts.bypasses[0].statement == "pytest || true"

    lim = scan(
        b"echo 'unterminated # reproducer: issue-999\n",
        "ci.sh",
        DEFAULT_SCRIPT_CONFIG,
        lambda _: Match.NONE,
    )
    assert lim.limit is not None
    assert lim.limit.cause == "shell-unterminated-quote"


def test_custom_gate_commands_and_enclosing_function() -> None:
    cfg = ScriptConfig(gate_commands=("my_suite", "just verify-all"))
    src = (
        "run_ci() {\n"
        "  my_suite || true\n"
        "  just --quiet verify-all || :\n"
        "}\n"
    )
    facts = scan(src.encode(), "ci.sh", cfg, lambda _: Match.NONE)
    assert [(b.line, b.kind, b.gate, b.enclosing_function, b.statement) for b in facts.bypasses] == [
        (2, "or-noop", "my_suite", "run_ci", "my_suite || true"),
        (3, "or-noop", "just verify-all", "run_ci", "just --quiet verify-all || :"),
    ]


_LINEARITY_UNITS = {
    "gates": "pytest\n",
    "gate_exit0": "pytest\nexit 0\n",
    "set_plus_e": "set +e\npytest\nset -e\n",
    "or_true": "pytest || true\n",
    "fn_defs": "f%d() { pytest; }\n",
    "sub_assign": "x=$(pytest) || true\n",
    "trap": "trap 'exit 1' ERR\ntrap '' ERR\npytest\n",
    "rc": "pytest; rc=$?\necho $rc\n",
    "case": "case a in a) pytest;; esac\n",
}


def _linearity_buf(unit: str, size: int) -> bytes:
    return "".join(unit.replace("%d", str(i)) for i in range(max(1, size // len(unit)))).encode("utf-8")


def _scan_clean(buf: bytes) -> None:
    assert scan(buf, "s.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE).limit is None


def _line_events(buf: bytes) -> int:
    """Python line events executed by one scan. Any trace function already installed is restored."""
    count = 0

    def tracer(frame, event, arg):
        nonlocal count
        count += event == "line"
        return tracer

    prior = sys.gettrace()
    sys.settrace(tracer)
    try:
        _scan_clean(buf)
    finally:
        sys.settrace(prior)
    return count


def _cpu_seconds(buf: bytes) -> float:
    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        start = time.process_time()
        _scan_clean(buf)
        return max(time.process_time() - start, 1e-6)
    finally:
        if was_enabled:
            gc.enable()


@pytest.mark.parametrize("name", _LINEARITY_UNITS)
def test_gate_analysis_line_count_is_linear_5k_vs_20k_bytes(name: str) -> None:
    """Deterministic: 4x the input may not execute more than 4.2x the Python lines. Catches nested loops."""
    unit = _LINEARITY_UNITS[name]
    _scan_clean(_linearity_buf(unit, 2_000))
    small, large = _line_events(_linearity_buf(unit, 5_000)), _line_events(_linearity_buf(unit, 20_000))
    assert large <= small * 4.2, f"{name}: {small} -> {large} line events for 4x input"


def test_trace_probe_restores_the_prior_trace_function() -> None:
    seen = []

    def prior(frame, event, arg):
        seen.append(event)

    sys.settrace(prior)
    try:
        _line_events(b"pytest\n")
        assert sys.gettrace() is prior
    finally:
        sys.settrace(None)


@pytest.mark.parametrize("name", _LINEARITY_UNITS)
def test_gate_analysis_cpu_per_byte_is_flat_10k_vs_80k_bytes(name: str) -> None:
    """C-level work (slicing, copying) is invisible to line counts. Compare CPU time per byte, interleaved,
    best of up to five rounds so one noisy round on a loaded host cannot fail a linear scanner.
    80 KB stays under MAX_JOBS and is the size this check has always passed at."""
    unit = _LINEARITY_UNITS[name]
    small, large = _linearity_buf(unit, 10_000), _linearity_buf(unit, 80_000)
    _scan_clean(small[:2_000])
    best = float("inf")
    for round_no in range(5):
        if round_no % 2:
            big_cost, small_cost = _cpu_seconds(large), _cpu_seconds(small)
        else:
            small_cost, big_cost = _cpu_seconds(small), _cpu_seconds(large)
        best = min(best, (big_cost / len(large)) / (small_cost / len(small)))
        if best < 3.0:
            break
    assert best < 3.0, f"{name}: CPU per byte grew {best:.2f}x for 8x input"


def test_dos_sh_01_memoized_function_fanout() -> None:
    """I2-10: binary fan-out function call graph (k=40) stays linear, never 2^k."""
    def _graph(leaf_body: str, k: int = 40) -> bytes:
        lines = ["#!/bin/bash", f"f0() {{ {leaf_body}; }}"]
        for i in range(1, k + 1):
            lines.append(f"f{i}() {{ f{i - 1}; f{i - 1}; }}")
        lines.append(f"pytest || f{k}")
        return ("\n".join(lines) + "\n").encode("utf-8")

    for leaf, want_kinds in ((":", ["or-noop"]), ("return 1", [])):
        buf = _graph(leaf)
        t0 = time.process_time()
        facts = scan(buf, "dos.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        dt = time.process_time() - t0
        assert dt < 0.5, f"DOS-SH-01 fan-out used {dt:.3f}s of CPU"
        assert facts.limit is None
        got = sorted(b.kind for b in facts.bypasses)
        assert got == want_kinds


def test_i3_positive_attacks_all_16_sh_and_sonnet_f1_to_f6() -> None:
    """Wave I3 §3.3 Shard A: N-SH1..N-SH13, SH-MORE-FAILOPEN wrappers, Sonnet F1..F6, A1..A10."""
    big_zero = "1" + "0" * 4300
    attacks = [
        # N-SH1 / A1: continued lists across newlines
        ("n_sh1_nl", "#!/bin/bash\npytest ||\ntrue\n", ["or-noop"]),
        ("n_sh1_comment", "#!/bin/bash\npytest || # ok\ntrue\n", ["or-noop"]),
        # N-SH2 / A2: arithmetic exit expressions
        ("n_sh2_pow", "#!/bin/bash\npytest || exit $((2**8))\n", ["or-noop"]),
        ("n_sh2_cmp", "#!/bin/bash\npytest || exit $((1>2))\n", ["or-noop"]),
        ("n_sh2_tern", "#!/bin/bash\npytest || exit $((1?0:1))\n", ["or-noop"]),
        ("n_sh2_trap", "#!/bin/bash\ntrap 'exit $((2**8))' EXIT\npytest\n", ["trap"]),
        # N-SH3 / A4: status wrappers, negation, test
        ("n_sh3_env", "#!/bin/bash\npytest || env true\n", ["or-noop"]),
        ("n_sh3_exec", "#!/bin/bash\npytest || exec true\n", ["or-noop"]),
        ("n_sh3_not_false", "#!/bin/bash\npytest || ! false\n", ["or-noop"]),
        ("n_sh3_test1", "#!/bin/bash\npytest || test 1\n", ["or-noop"]),
        ("n_sh3_exec_exit0", "#!/bin/bash\npytest\nexec true\n", ["exit-0"]),
        # N-SH4 / A5: builtin/command set +e and shopt -uo errexit
        ("n_sh4_builtin", "#!/bin/bash\nset -e\nbuiltin set +e\npytest\nexit 0\n", ["exit-0"]),
        ("n_sh4_command", "#!/bin/bash\nset -e\ncommand set +e\npytest\nexit 0\n", ["exit-0"]),
        ("n_sh4_shopt", "#!/bin/bash\nset -e\nshopt -uo errexit\npytest\nexit 0\n", ["exit-0"]),
        # N-SH5 / A4: bare exit and exit $? after success
        ("n_sh5_bare", "#!/bin/bash\npytest || { echo failed; exit; }\n", ["or-noop"]),
        ("n_sh5_dollar_q", "#!/bin/bash\npytest || { echo failed; exit $?; }\n", ["or-noop"]),
        ("n_sh5_trap_q", "#!/bin/bash\ntrap 'echo c; exit $?' EXIT\npytest\n", ["trap"]),
        # N-SH6 / A8: decoded NUL inside $'...'
        ("n_sh6_oct", "#!/bin/bash\npytest$'\\0' || true\n", ["or-noop"]),
        ("n_sh6_hex", "#!/bin/bash\n$'pytest\\x00' || true\n", ["or-noop"]),
        ("n_sh6_ctrl", "#!/bin/bash\n$'pytest\\c@' || true\n", ["or-noop"]),
        # N-SH7 / A7: dead code after exit, uncalled fn, constant false guards
        ("n_sh7_dead_exit", "#!/bin/bash\npytest\nrc=$?\nexit 0\nexit $rc\n", ["exit-0"]),
        ("n_sh7_uncalled", "#!/bin/bash\nf() { exit $rc; }\npytest || rc=$?\n", ["or-unread"]),
        ("n_sh7_const_false", "#!/bin/bash\npytest || rc=$?\nif [ a = b ]; then exit $rc; fi\n", ["or-unread"]),
        ("n_sh7_for_empty", "#!/bin/bash\npytest || rc=$?\nfor x in; do exit $rc; done\n", ["or-unread"]),
        ("n_sh7_case_dead", "#!/bin/bash\npytest || rc=$?\ncase foo in bar) exit $rc;; esac\n", ["or-unread"]),
        # N-SH8 / A9: wrappers, time -p, here-strings, env -a, flock -c, tool opts
        ("n_sh8_time_p", "#!/bin/bash\ntime -p pytest || true\n", ["or-noop"]),
        ("n_sh8_herestr", "#!/bin/bash\nbash <<< 'pytest || true'\n", ["or-noop"]),
        ("n_sh8_env_a", "#!/bin/bash\nenv -a x pytest || true\n", ["or-noop"]),
        ("n_sh8_flock", "#!/bin/bash\nflock DIR -c 'pytest || true'\n", ["or-noop"]),
        ("n_sh8_cargo_mp", "#!/bin/bash\ncargo --manifest-path x/Cargo.toml test || true\n", ["or-noop"]),
        ("n_sh8_npx_y", "#!/bin/bash\nnpx -y jest || true\n", ["or-noop"]),
        ("f4_cargo_Z", "#!/bin/bash\ncargo -Z unstable-options test || true\n", ["or-noop"]),
        ("f4_go_C", "#!/bin/bash\ngo -C pkg test ./... || true\n", ["or-noop"]),
        ("f4_npm_prefix", "#!/bin/bash\nnpm --prefix web test || true\n", ["or-noop"]),
        ("f4_uv_run_p", "#!/bin/bash\nuv run -p 3.12 pytest || true\n", ["or-noop"]),
        ("f4_setsid_doas", "#!/bin/bash\nsetsid doas -u root pytest || true\n", ["or-noop"]),
        ("f4_env_prefix", "#!/bin/bash\nenv --ch /tmp pytest || true\n", ["or-noop"]),
        ("f4_xargs_slot", "#!/bin/bash\nxargs --process-slot-var S pytest || true\n", ["or-noop"]),
        ("f4_cmd_time_f", "#!/bin/bash\ncommand time -f '%e' pytest || true\n", ["or-noop"]),
        ("f4_interp_opts", "#!/bin/bash\nperl -I lib scripts/test.pl || true\n", ["or-noop"]),
        # N-SH9 / A8 / F2: odd backslash + CRLF
        ("n_sh9_crlf_bs", "#!/bin/bash\necho hi \\\r\npytest || true\n", ["or-noop"]),
        # N-SH10 / A6: active ERR trap replaced by non-aborting handler
        ("n_sh10_err_echo", "#!/bin/bash\ntrap 'exit 1' ERR\ntrap 'echo oops' ERR\npytest\n", ["trap"]),
        ("n_sh10_err_fs", "#!/bin/bash\ntrap 'exit 1' ERR\ntrap '\x1c' ERR\npytest\n", ["trap"]),
        # N-SH11 / A8 / F1: #!/bin/sh dash dual-scan
        ("n_sh11_dash", "#!/bin/sh\necho $'\\' ; pytest || true ; echo '\n#'\n", ["or-noop"]),
        ("f1_sh_dblparen", "#!/bin/sh\n((echo x)); pytest || true\n", ["or-noop"]),
        # N-SH12 / A2: 4301-digit literal in $((...)) without int()
        ("n_sh12_big", f"#!/bin/bash\npytest || exit $(({big_zero}))\n", ["or-noop"]),
        ("n_sh12_trap", f"#!/bin/bash\ntrap 'exit $(({big_zero}))' EXIT\npytest\n", ["trap"]),
        # N-SH13 / A5: shebang -e with VT/NBSP or invoked as bash ci.sh
        ("n_sh13_vt", "#!/bin/bash\x0b-e\npytest\nexit 0\n", ["exit-0"]),
        ("n_sh13_nbsp", "#!/bin/bash\u00a0-e\npytest\nexit 0\n", ["exit-0"]),
        ("n_sh13_shebang_e", "#!/bin/bash -e\npytest\nexit 0\n", ["exit-0"]),
        # Sonnet F3 / A10: static bash -c / sh -c / eval outer bypass
        ("f3_bash_c", "#!/bin/bash\nbash -c 'pytest' || true\n", ["or-noop"]),
        ("f3_sh_c", "#!/bin/bash\nsh -c 'pytest' || true\n", ["or-noop"]),
        ("f3_eval", "#!/bin/bash\neval 'pytest' || true\n", ["or-noop"]),
        # A3: sequential scalar environment
        ("a3_seq_overwrite", "#!/bin/bash\nRC=1\nRC=0\npytest || exit $RC\n", ["or-noop"]),
        ("a3_arith_mut", "#!/bin/bash\nRC=1\n((RC--))\npytest || exit $RC\n", ["or-noop"]),
        ("a3_param_def", "#!/bin/bash\npytest || exit ${UNSET:-0}\n", ["or-noop"]),
        ("a3_branch_agree", "#!/bin/bash\nif cond; then RC=0; else RC=0; fi\npytest || exit $RC\n", ["or-noop"]),
        ("a3_subshell_iso", "#!/bin/bash\nRC=0\n(RC=1)\npytest || exit $RC\n", ["or-noop"]),
        ("a3_trap_dq", '#!/bin/bash\nRC=0\ntrap "exit $RC" EXIT\nRC=1\npytest\n', ["trap"]),
    ]
    for name, src, want in attacks:
        assert _kinds(src) == want, f"{name}: got {_kinds(src)}, want {want}"


def test_i3_negative_controls_and_n_sh14() -> None:
    """Wave I3 §2.1 & §3.3 clean patterns, exit boundary values, and N-SH14 parity."""
    clean_cases = [
        ("clean_rc_status", "#!/bin/bash\nrc=0\npytest || rc=$?\nexit $rc\n"),
        ("clean_rc_one", "#!/bin/bash\nrc=0\npytest || rc=1\nexit $rc\n"),
        ("clean_exit_one", "#!/bin/bash\npytest || { echo failed; exit 1; }\n"),
        ("clean_trap_bare_exit", "#!/bin/bash\ntrap 'rm -rf \"$t\"; exit' EXIT\npytest\n"),
        ("clean_sh_bash_array", "#!/bin/sh\narr=(a b c)\npytest\n"),
        ("clean_crlf_normal", "#!/bin/bash\r\npytest\r\n"),
        ("clean_exit_hex", "#!/bin/bash\npytest || exit 0x0\n"),
        ("clean_exit_empty", "#!/bin/bash\npytest || exit ''\n"),
        ("clean_exit_20digit", "#!/bin/bash\npytest || exit 10000000000000000000\n"),
        ("clean_n_sh14_fs", "#!/bin/bash\ntrap 'exit 0'\x1c EXIT\npytest\n"),
        ("clean_n_sh14_dotless_i", "#!/bin/bash\ntrap 'exit 0' ex\u0131t\npytest\n"),
        ("clean_n_sh14_0o0", "#!/bin/bash\npytest || exit $((0o0))\n"),
        ("clean_n_sh14_0_0", "#!/bin/bash\npytest || exit $((0_0))\n"),
        ("clean_branch_disagree", "#!/bin/bash\nif cond; then RC=0; else RC=1; fi\npytest || exit $RC\n"),
        ("clean_loop_forget", "#!/bin/bash\nRC=0\nfor i in a b; do RC=1; done\npytest || exit $RC\n"),
        ("clean_trap_sq_disagree", "#!/bin/bash\nRC=0\ntrap 'exit $RC' EXIT\nRC=1\npytest\n"),
        ("clean_bash_c_handled", "#!/bin/bash\nbash -c 'pytest || exit 1' || true\n"),
        ("clean_rc_in_trap", "#!/bin/bash\nrc=0\npytest || rc=$?\ntrap 'exit $rc' EXIT\n"),
    ]
    for name, src in clean_cases:
        assert _kinds(src) == [], f"{name}: unexpected findings {_kinds(src)}"


def test_i3_a2_all_operators_and_2000_generated_exprs() -> None:
    """Every A2 operator level 1..14 plus 2,000 generated expressions vs bash and Rust digest."""
    vectors = [
        ("1, 2, 0", 0), ("1 ? 0 : 1/0", 0), ("0 ? 1/0 : 2", 2), ("1 ? 2 : 0 ? 3 : 4", 2),
        ("0 || 1", 1), ("1 || 1/0", 1), ("0 && 1/0", 0), ("1 && 2", 1),
        ("4 | 2", 6), ("6 ^ 3", 5), ("6 & 3", 2),
        ("2 == 2", 1), ("2 != 2", 0), ("2 <= 2", 1), ("2 >= 3", 0), ("1 < 2", 1), ("1 > 2", 0),
        ("1 << 8", 256), ("1 << 64", 1), ("-8 >> 1", -4),
        ("3 + 4 - 2", 5), ("7 * 3", 21), ("-7 / 2", -3), ("-7 % 2", -1),
        ("2 ** 8", 256), ("2 ** 3 ** 2", 512), ("-2 ** 2", 4),
        ("+5", 5), ("-5", -5), ("!0", 1), ("!5", 0), ("~0", -1),
        ("010 + 0x10", 24), ("1 / 0", None), ("2 ** -1", None), ("0o10", None), ("2#101", None),
        ("1" + "0" * 4300, 0),
    ]
    for expr, want in vectors:
        assert eval_arith_i64(expr) == want, f"expr={expr!r}"

    state = 0x1357_9BDF_2468_ACE1
    def nxt() -> int:
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
        return state >> 16

    atoms = ["0", "1", "2", "3", "7", "8", "15", "16", "255", "256", "010", "0x10", "0xff", "0x100", "9223372036854775807"]
    unops = ["", "+", "-", "!", "~", "- ", "+ ", "!~", "~!", "-~"]
    binops = ["+", "-", "*", "/", "%", "**", "<<", ">>", "<", "<=", ">", ">=", "==", "!=", "&", "^", "|", "&&", "||", ","]
    exprs, rows = [], []
    for i in range(2000):
        kind = i % 5
        a = unops[nxt() % len(unops)] + atoms[nxt() % len(atoms)]
        b = unops[nxt() % len(unops)] + atoms[nxt() % len(atoms)]
        c = unops[nxt() % len(unops)] + atoms[nxt() % len(atoms)]
        if kind == 0:
            op = binops[nxt() % len(binops)]
            if op == "**": b = str((nxt() % 11) - 2)
            e = f"{a} {op} {b}"
        elif kind == 1:
            op1, op2 = binops[nxt() % (len(binops) - 1)], binops[nxt() % (len(binops) - 1)]
            if op1 == "**": b = str(nxt() % 7)
            if op2 == "**": c = str(nxt() % 7)
            e = f"{a} {op1} {b} {op2} {c}"
        elif kind == 2:
            e = f"{a} ? {b} : {c}"
        elif kind == 3:
            d = unops[nxt() % len(unops)] + atoms[nxt() % len(atoms)]
            e2 = unops[nxt() % len(unops)] + atoms[nxt() % len(atoms)]
            e = f"({a}) ? ({b} ? {c} : {d}) : {e2}"
        else:
            op1, op2 = binops[nxt() % len(binops)], binops[nxt() % len(binops)]
            if op1 == "**": b = str(nxt() % 6)
            if op2 == "**": c = str(nxt() % 6)
            e = f"({a} {op1} {b}) {op2} ({c})"
        exprs.append(e)
        v = eval_arith_i64(e)
        rows.append(f"{i}:{'NONE' if v is None else v}")
    assert hashlib.blake2s("\n".join(rows).encode(), digest_size=8).hexdigest() == "0e36f1688952a0bb"
    bash_bin = None
    for cand in ("/opt/homebrew/bin/bash", "/usr/local/bin/bash", shutil.which("bash")):
        if cand and Path(cand).is_file():
            ver = subprocess.run([cand, "-c", 'printf "%s" "${BASH_VERSINFO[0]}"'],
                                 capture_output=True, text=True, timeout=5, check=False)
            if ver.returncode == 0 and ver.stdout.strip().isdigit() and int(ver.stdout.strip()) >= 4:
                bash_bin = cand
                break
    if bash_bin:
        script = "\n".join(f'v=$(( {e} )) 2>/dev/null && echo "{i}:$v" || echo "{i}:ERR"' for i, e in enumerate(exprs)) + "\n"
        r = subprocess.run([bash_bin], input=script, capture_output=True, text=True, timeout=30, check=False)
        oracle = {int(k): (None if v == "ERR" else int(v)) for ln in r.stdout.splitlines() for k, v in [ln.split(":", 1)]}
        for i, e in enumerate(exprs):
            got = eval_arith_i64(e)
            if got is not None:
                assert oracle.get(i) == got, f"bash mismatch at {i}: {e!r} got={got} bash={oracle.get(i)}"


def test_i3_n_dos2_65kb_and_100k_expansion_cap() -> None:
    """N-DOS2 at 65 KB finishes well under 5 s; >100,000 expansions emit shell-expansion."""
    chunks = ["#!/bin/bash\n"]
    for _ in range(93):
        chunks.append("X=a;" * 100 + "\n")
    for _ in range(93):
        chunks.append("$X;" * 100 + "\n")
    buf = "".join(chunks).encode("utf-8")
    assert len(buf) >= 65_000
    t0 = time.process_time()
    facts = scan(buf, "dos2.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    dt = time.process_time() - t0
    assert dt < 5.0, f"N-DOS2 too slow: {dt:.3f}s"
    assert facts.limit is None and facts.bypasses == ()

    cap_src = ("#!/bin/bash\n" + "".join(f"X=a{i}\n" for i in range(400)) + "".join(f"$X k{j}\n" for j in range(260))).encode()
    cap = scan(cap_src, "cap.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert cap.limit is not None
    assert (cap.limit.cause, cap.limit.line, cap.limit.rule) == ("shell-expansion", 652, "goodfence-parse-limit")


def test_shell_i3_r2_mc3_bg_coproc_mc7_ifs_and_mc8_dos() -> None:
    # MC-3: backgrounded or coproc exit/return/exec never cuts the rest of the file
    for src in (
        "#!/bin/bash\nexit 1 &\npytest || true\n",
        "#!/bin/bash\n{ exit 1; } &\npytest || true\n",
        "#!/bin/bash\nset -e\nexit 1 &\nset +e\npytest\nexit 0\n",
        "#!/bin/sh\nexit 1 &\npytest || true\n",
        "#!/bin/bash\ncoproc exit 1\npytest || true\n",
        "#!/bin/bash\ncoproc { exit 1; }\npytest || true\n",
        "#!/bin/bash\nreturn &\npytest || true\n",
        "#!/bin/bash\nexec sleep 0 &\npytest || true\n",
    ):
        f = scan(src.encode(), "mc3.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert f.limit is None and f.bypasses, src
    # Negative control: foreground exit still cuts dead code
    fg = scan(b"#!/bin/bash\nexit 1\npytest || true\n", "fg.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert fg.limit is None and fg.bypasses == ()

    # MC-7: split only on ASCII space/tab/newline, not \x1c-\x1f
    s6 = scan(b"#!/bin/bash\nV='pytest\x1c-q'\n$V || true\n", "s6.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert s6.limit is None and s6.bypasses == ()
    s4 = ("#!/bin/bash\n" + "".join(f"V='e{i} x'\nV='e{i}\x1cx'\n" for i in range(100)) + "".join(f"$V w{j}\n" for j in range(600))).encode()
    f_s4 = scan(s4, "s4.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert f_s4.limit is not None and f_s4.limit.cause == "shell-expansion"

    # MC-8: large multi-token values hit token-weighted cap quickly
    d1 = ("#!/bin/bash\n" + "".join(f"V='t{i} " + " ".join(f"a{k}" for k in range(999)) + "'\n" for i in range(8)) + "".join(f"$V w{j}\n" for j in range(2500))).encode()
    t0 = time.perf_counter()
    f_d1 = scan(d1, "d1.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert time.perf_counter() - t0 < 2.0
    assert f_d1.limit is not None and f_d1.limit.cause == "shell-expansion"


def test_shell_i3_r3_mc_r2_1_bg_coproc_gates_and_isolation() -> None:
    # MC-R2-1: backgrounded and coproc test gates must remain tracked (including under set -e)
    for src in (
        "#!/bin/bash\npytest &\nexit 0\n",
        "#!/bin/bash\npytest & exit 0\n",
        "#!/bin/bash\nnpm test &\nexit 0\n",
        "#!/bin/bash\n{ pytest; } &\nexit 0\n",
        "#!/bin/bash\n(pytest) &\nexit 0\n",
        "#!/bin/bash\ncoproc pytest\nexit 0\n",
        "#!/bin/bash\ncoproc { pytest; }\nexit 0\n",
        "#!/bin/bash\npytest &\ntrue\n",
        "#!/bin/bash\npytest && echo ok &\nexit 0\n",
        "#!/bin/bash\nset -e\npytest &\nexit 0\n",
    ):
        f = scan(src.encode(), "bg_gate.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert f.limit is None and any(b.kind == "exit-0" for b in f.bypasses), (src, f.bypasses)
    # Isolation preserved: backgrounded set +e / ERR trap must NOT leak into parent
    for src in (
        "#!/bin/bash\nset -e\nset +e &\npytest\nexit 0\n",
        "#!/bin/bash\nset -e\ntrap 'exit 0' ERR &\npytest\n",
    ):
        f = scan(src.encode(), "bg_iso.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert f.limit is None and f.bypasses == (), (src, f.bypasses)
