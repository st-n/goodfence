"""Lexer, dialect, ingest, suppression, edge, function, fuzz & 20k/80k linearity tests for Bash."""

from __future__ import annotations

import gc
import json
from pathlib import Path
import random
import time
from typing import Any

import pytest

from goodfence.langs._script_common import Match, ScriptFacts
from goodfence.langs._shell_lex import ShellLimit, unescape_ansi
from goodfence.langs.shell import dialect, lex, scan
from goodfence.script_config import DEFAULT_SCRIPT_CONFIG, ScriptConfig

CASES_PATH = Path(__file__).with_name("shell_cases.json")
CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
ALL_CASES = CASES_DATA["cases"]


def _make_lookup(mapping: dict[str, str]):
    def _lookup(cand: str) -> Match:
        val = mapping.get(cand)
        if val is None:
            return Match.NONE
        if val == "*MANY*":
            return Match.MANY
        return Match.ONE(val)

    return _lookup


def _facts_dict(f: ScriptFacts) -> dict[str, object]:
    return {
        "functions": [
            {
                "name": fn.name,
                "line": fn.line,
                "end_line": fn.end_line,
                "body_tokens": fn.body_tokens,
                "statements": [
                    {"key": s.key8.hex(), "weight": s.token_count, "tokens": list(s.norm_tokens)}
                    for s in fn.statements
                ],
            }
            for fn in f.functions
        ],
        "suppressions": [
            {"line": s.line, "kind": s.kind, "lint": s.lint, "target": s.target}
            for s in f.suppressions
        ],
        "bypasses": [
            {
                "line": b.line,
                "kind": b.kind,
                "gate": b.gate,
                "enclosing_function": b.enclosing_function,
                "statement": b.statement,
                "rule": b.rule,
            }
            for b in f.bypasses
        ],
        "edges": [
            {"line": e.line, "raw": e.raw, "kind": e.kind, "target": e.target, "status": e.status}
            for e in f.edges
        ],
        "limit": (
            {"cause": f.limit.cause, "line": f.limit.line, "rule": f.limit.rule}
            if f.limit is not None
            else None
        ),
        "line_count": f.line_count,
        "token_count": f.token_count,
    }


@pytest.mark.parametrize(
    "case",
    [c for c in ALL_CASES if c["group"] in ("suppressions", "edges", "limits", "tbl_lex", "config_and_clones", "i2_bash")],
    ids=lambda c: c["id"],
)
def test_shell_lex_and_structure_cases(case: dict[str, Any]) -> None:
    cfg = ScriptConfig(
        gate_commands=tuple(case["gate_commands"]),
        source_roots=tuple(case["source_roots"]),
    )
    facts = scan(
        str(case["source"]).encode("utf-8"),
        str(case["path"]),
        cfg,
        _make_lookup(case["lookup"]),
    )
    assert _facts_dict(facts) == case["facts"]


def test_ingest_boms_crlf_and_invalid_utf8() -> None:
    # UTF-8 BOM stripped + CRLF normalized
    src = b"\xef\xbb\xbf#!/bin/bash\r\npytest || true\r\n"
    facts = scan(src, "ci.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.limit is None
    assert facts.line_count == 2
    assert len(facts.bypasses) == 1
    assert facts.bypasses[0].line == 2
    assert facts.bypasses[0].kind == "or-noop"

    # UTF-16 LE / BE BOM -> shell-encoding at line 1
    for bom in (b"\xff\xfe", b"\xfe\xff"):
        bad = scan(bom + b"e\x00c\x00h\x00o\x00\n\x00", "u16.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert bad.limit is not None
        assert bad.limit.cause == "shell-encoding"
        assert bad.limit.line == 1
        assert bad.limit.rule == "goodfence-parse-limit"
        assert bad.bypasses == ()
        assert bad.functions == ()

    # Invalid UTF-8 bytes replaced cleanly without crashing
    bad_utf8 = b"echo \xff\xfeok\npytest || true\n"
    facts_rep = scan(bad_utf8, "bad.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts_rep.limit is None
    assert len(facts_rep.bypasses) == 1


def test_dialect_detection_and_ansi_unescape() -> None:
    assert dialect("#!/bin/sh\n") == "sh"
    assert dialect("#!/usr/bin/env dash\n") == "sh"
    assert dialect("#!/usr/bin/env -S ash -e\n") == "sh"
    assert dialect("#!/usr/bin/env -S A=1 sh\n") == "sh"
    assert dialect("#!/usr/bin/env -S -i sh\n") == "sh"
    assert dialect("#!/usr/bin/env FOO=1 sh\n") == "sh"
    assert dialect("#!/bin/busybox sh\n") == "sh"
    assert dialect("#!/usr/bin/nice sh\n") == "sh"
    assert dialect("#!/usr/bin/env bash\n") == "bash"
    assert dialect("#!/usr/bin/env -u X -C /var/tmp -- bash\n") == "bash"
    assert dialect("#!/bin/zsh\n") == "either"
    assert dialect("#!/bin/ksh\n") == "either"
    assert dialect("#!/usr/bin/custom-wrapper bash\n") == "either"
    assert dialect("echo hi\n") == "either"

    out, bad = unescape_ansi(r"a\nb\tc\'\"\x41\101\u0042\U00000043\e\ca\cA")
    assert not bad
    assert out == "a\nb\tc'\"AABC\x1b\x01\x01"
    for non_ascii in ("ß", "İ", "ﬁ"):
        u_out, u_bad = unescape_ansi(f"\\c{non_ascii}")
        assert not u_bad
        assert u_out == chr(ord(non_ascii) ^ 0x40)


def test_i2_nul_utf16_and_unbalanced_lines() -> None:
    # I2-01: NUL reports shell-encoding at exact line of first NUL; UTF-16 BOM wins at line 1
    for payload, want_line in (
        (b"\x00pytest || true\n", 1),
        (b"\n\x00pytest || true\n", 2),
        (b"#!/bin/bash\n:\npyt\x00est || true\n", 3),
        (b"\xff\xfe\n\x00p\x00", 1),
        (b"\xfe\xff\x00\n\x00p", 1),
    ):
        lim = scan(payload, "nul.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE).limit
        assert lim is not None
        assert (lim.cause, lim.line, lim.rule) == ("shell-encoding", want_line, "goodfence-parse-limit")

    # I2-11: stray closers fail closed with shell-unbalanced at exact line
    for src, want_line in (
        ("(done)\n", 1),
        ("function()\n", 1),
        ("echo ok\n(fi)\n", 2),
        ("f() (done)\n", 1),
        ("! (done)\n", 1),
    ):
        lim = scan(src.encode("utf-8"), "bad.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE).limit
        assert lim is not None
        assert (lim.cause, lim.line, lim.rule) == ("shell-unbalanced", want_line, "goodfence-parse-limit")


def test_shellcheck_suppression_laws() -> None:
    src = (
        "#!/bin/bash\n"
        "# shellcheck disable=SC2086,SC2046\n"
        "# shellcheck disable=all # reason\n"
        "echo hi\n"
        "# shellcheck disable=SC2000-SC2099\n"
        "#shellcheck disable=2034\n"
        '# shellcheck disable="SC2155"\n'
        "# ShellCheck disable=SC2086\n"
        "## shellcheck disable=SC2086\n"
        "# shellcheck disable=sc2086\n"
        "# shellcheck disable=SC2086 trailing prose\n"
        "# shellcheck disable=SC2086, SC2046\n"
        "echo bye # shellcheck disable=SC2086\n"
    )
    facts = scan(src.encode("utf-8"), "sup.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert [(s.line, s.kind, s.lint) for s in facts.suppressions] == [
        (2, "shellcheck-file", "SC2046"),
        (2, "shellcheck-file", "SC2086"),
        (3, "shellcheck-file", "all"),
        (5, "shellcheck", "SC2000-SC2099"),
        (6, "shellcheck", "SC2034"),
        (7, "shellcheck", "SC2155"),
    ]


def test_source_edge_resolution_without_disk() -> None:
    calls: list[str] = []
    repo = {
        "scripts/ci/local.sh": "scripts/ci/local.sh",
        "scripts/lib/shared.sh": "scripts/lib/shared.sh",
        "scripts/ci/rel.sh": "scripts/ci/rel.sh",
    }

    def lookup(cand: str) -> Match:
        calls.append(cand)
        return Match.ONE(repo[cand]) if cand in repo else Match.NONE

    src = (
        "source local.sh\n"
        ". shared.sh\n"
        'source "$(dirname "$0")/rel.sh"\n'
        'source "${BASH_SOURCE%/*}/missing.sh"\n'
        "source /usr/local/lib/ext.sh\n"
        'source "$DYNAMIC/foo.sh"\n'
        "# shellcheck source=local.sh\n"
    )
    cfg = ScriptConfig(source_roots=("scripts/lib",))
    facts = scan(src.encode("utf-8"), "scripts/ci/run.sh", cfg, lookup)
    assert [(e.line, e.status, e.target) for e in facts.edges] == [
        (1, "resolved", "scripts/ci/local.sh"),
        (2, "resolved", "scripts/lib/shared.sh"),
        (3, "resolved", "scripts/ci/rel.sh"),
        (4, "unresolved", None),
        (5, "external", None),
        (6, "unresolved", None),
    ]
    assert "scripts/ci/local.sh" in calls


def test_job_limit_and_nesting_fail_closed() -> None:
    many_bt = "`a` " * 4200 + "\n"
    facts = scan(many_bt.encode("utf-8"), "jobs.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.limit is not None
    assert facts.limit.cause == "shell-job-limit"
    assert facts.limit.rule == "goodfence-parse-limit"


def test_lex_linearity_20k_vs_80k_bytes() -> None:
    """Prove cost/byte does not double between ~20k and ~80k bytes across adversarial inputs."""
    generators = {
        "arith_seq_fail": lambda target: "((a) ; (b))\n" * (target // 12),
        "arith_nested_fail": lambda target: ("(" * 40 + "a" + ") " * 40 + "\n") * (target // 122),
        "arith_cmd_shift": lambda target: "x=$(((1)+2))\n" * (target // 13),
        "continuations": lambda target: "echo a" + "\\\n" * (target // 2) + "b\n",
        "case_arms": lambda target: "case x in " + "a) b;; " * (target // 7) + "esac\n",
        "long_comment": lambda target: "#" + "a" * target + "\n",
        "long_dq": lambda target: '"' + "a" * target + '"\n',
        "and_chain": lambda target: "a && " * (target // 5) + "b\n",
        "arith_deep_ok": lambda target: "((((((1))))))\n" * (target // 14),
    }
    # Adversarial unclosed `((# "` must fail fast with shell-nesting (no O(n^2) lookahead)
    lim20 = scan(('((# "\n' * 3500).encode("utf-8"), "q20.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    lim80 = scan(('((# "\n' * 14000).encode("utf-8"), "q80.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert lim20.limit is not None and lim20.limit.cause == "shell-nesting"
    assert lim80.limit is not None and lim80.limit.cause == "shell-nesting"
    for name, gen in generators.items():
        s20 = gen(20_000)
        s80 = gen(80_000)
        r20 = lex(s20)
        r80 = lex(s80)
        spb20 = r20.steps / len(s20)
        spb80 = r80.steps / len(s80)
        assert spb80 <= max(spb20 * 1.5, 4.0), f"{name}: steps/byte grew {spb20:.2f} -> {spb80:.2f}"

        def _best_us_per_byte(src: str) -> float:
            best = float("inf")
            for _ in range(5):
                gc.collect()
                was_enabled = gc.isenabled()
                gc.disable()
                try:
                    t0 = time.process_time()
                    lex(src)
                    dt = max(time.process_time() - t0, 1e-6)
                finally:
                    if was_enabled:
                        gc.enable()
                best = min(best, dt / len(src))
            return best

        us_per_byte_20 = _best_us_per_byte(s20)
        us_per_byte_80 = _best_us_per_byte(s80)
        assert us_per_byte_80 < us_per_byte_20 * 2.0, (
            f"{name}: cpu time/byte doubled ({us_per_byte_20*1e6:.2f} -> {us_per_byte_80*1e6:.2f} us/B)"
        )


def test_deterministic_lexer_fuzzer() -> None:
    """Fuzz quotes, #, $(, backtick, <<, and newlines; must never crash and must bound steps."""
    rng = random.Random(20261216)
    alphabet = ["'", '"', "#", "$(", ")", "`", "<<", "<<-", "\n", "\\", "${", "}", "((", "))", " ", "a", "EOF", ";", "||", "&&"]
    for _ in range(250):
        src = "".join(rng.choice(alphabet) for _ in range(rng.randint(10, 140)))
        try:
            res = lex(src)
            assert res.steps <= len(src) * 20 + 64
        except ShellLimit as exc:
            assert exc.cause.startswith("shell-")
            assert exc.line >= 1
        facts = scan(src.encode("utf-8"), "fuzz.sh", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert facts.line_count >= 0
