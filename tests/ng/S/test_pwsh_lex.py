"""PowerShell lexer, encoding, extents, parse limits, linearity, and fuzz tests."""

from __future__ import annotations

import gc
import hashlib
import json
from pathlib import Path
import random
import time

import pytest

from goodfence.langs._pwsh_lex import PWSH_WS, PwshLimit, decode_pwsh, is_word_char, lex_pwsh
from goodfence.langs._script_common import Match
from goodfence.langs.pwsh import _is_absolute_path, scan
from goodfence.script_config import DEFAULT_SCRIPT_CONFIG
from tests._kit import assert_flat_cost

HERE = Path(__file__).resolve().parent
CASES_DATA = json.loads((HERE / "pwsh_cases.json").read_text(encoding="utf-8"))
EXTENTS_DATA = json.loads((HERE / "pwsh_extents.json").read_text(encoding="utf-8"))

LINEARITY_PATTERNS: dict[str, str] = {
    "plain": "foo -a $b 'c' \"d\"\n",
    "dq-sub": '"a $(b "c $(d)") e"\n',
    "here": "@'\nx\n'@\n",
    "backtick": "a`b`c ",
    "open[": "$a[1][2]\n",
    "comment": "<# # #>\n",
    "dollar": "$ $ $ ",
    "lt": "< ",
    "at": "@ ",
    "minus": "- ",
    "attr": "[a(b='c')]\n",
    "gates": "pytest\n",
    "gates+exit": "pytest\nexit 0\n",
    "try": "try { pytest } catch {}\n",
    "or": "pytest || Write-Host x\n",
}


@pytest.mark.parametrize(
    "case",
    EXTENTS_DATA["cases"],
    ids=[c["name"] for c in EXTENTS_DATA["cases"]],
)
def test_pwsh_extents_match_oracle(case: dict[str, object]) -> None:
    text = decode_pwsh(str(case["src"]).encode("utf-8"))
    res = lex_pwsh(text)
    got = [[a, b] for a, b in res.extents]
    assert got == case["extents"]


@pytest.mark.parametrize(
    "case",
    CASES_DATA["limits"],
    ids=[c["name"] for c in CASES_DATA["limits"]],
)
def test_pwsh_parse_limits(case: dict[str, object]) -> None:
    src = str(case["src"]).encode("utf-8")
    facts = scan(src, "limit.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.limit is not None
    assert facts.limit.cause == case["cause"]
    assert facts.limit.rule == "goodfence-parse-limit"
    assert facts.limit.line >= 1
    assert facts.bypasses == ()
    assert facts.functions == ()
    assert facts.suppressions == ()
    assert facts.edges == ()


def test_pwsh_encoding_bom_and_crlf() -> None:
    body = "$x = 'é'\r\nInvoke-Pester -EA Ignore\r\n"
    for encoded in (
        b"\xef\xbb\xbf" + body.encode("utf-8"),
        body.encode("utf-16"),
        b"\xfe\xff" + body.encode("utf-16-be"),
    ):
        manifest = scan(encoded, "bom.PSD1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert manifest.limit is None and not manifest.bypasses
        assert manifest.line_count == 2
        facts = scan(encoded, "bom.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert manifest.token_count == facts.token_count
        assert facts.limit is None
        assert facts.line_count == 2
        assert [(b.line, b.kind, b.gate) for b in facts.bypasses] == [
            (2, "ea-silent", "invoke-pester")
        ]


def test_pwsh_invalid_encodings_fail_closed() -> None:
    bad_samples = (
        b"\xff\xfe\x41",  # odd-length UTF-16LE
        b"\xfe\xff\x00",  # odd-length UTF-16BE
        b"\xff\xfe\x00\xd8",  # unpaired high surrogate UTF-16LE
        b"\xff\xfe\x00\x00I\x00\x00\x00",  # UTF-32LE BOM (I2-14)
        b"\x00\x00\xfe\xff\x00\x00\x00I",  # UTF-32BE BOM (I2-14)
        b"\x80\x81\x82",  # invalid UTF-8
        b"\xef\xbb\xbf\xff\xfe",  # UTF-8 BOM followed by invalid UTF-8
    )
    for raw in bad_samples:
        with pytest.raises(PwshLimit) as exc_info:
            decode_pwsh(raw)
        assert exc_info.value.cause == "powershell-encoding"
        facts = scan(raw, "bad.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert scan(raw, "bad.psd1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE) == facts
        assert facts.limit is not None
        assert facts.limit.cause == "powershell-encoding"
        assert facts.limit.line == 1
        assert facts.limit.rule == "goodfence-parse-limit"
        assert facts.line_count == 0
        assert facts.token_count == 0


def test_pwsh_lexer_constructs_and_braced_vars() -> None:
    src = (
        "${global:LASTEXITCODE} = 0\n"
        "Write-Host `\"ok`\" 'it''s' \u201csmart\u201d\n"
        "<# block <# not nested #>\n"
        "Invoke-Pester `\n \u2013ErrorAction Ignore\n"
    )
    facts = scan(src.encode("utf-8"), "constructs.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert facts.limit is None
    assert facts.line_count == 5
    assert [(b.line, b.kind, b.gate) for b in facts.bypasses] == [
        (4, "ea-silent", "invoke-pester")
    ]


def test_pwsh_linearity_20k_vs_80k() -> None:
    for name, unit in LINEARITY_PATTERNS.items():
        s20 = (unit * (20_000 // len(unit))).encode("utf-8")
        s80 = (unit * (80_000 // len(unit))).encode("utf-8")
        # Warm once; GC is paused while measuring.
        scan(s20, "lin.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        scan(s80, "lin.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert_flat_cost(name, _bench_ns_per_byte, s20, s80, limit=2.0)


def test_flat_cost_check_rejects_growth_and_survives_a_slow_stretch() -> None:
    small, large = b"a" * 20, b"a" * 80
    with pytest.raises(AssertionError, match="quadratic: .* in every measurement: 20 -> 80, 20 -> 80, 20 -> 80"):
        assert_flat_cost("quadratic", lambda data: float(len(data)), small, large, limit=2.0)
    calls = iter(range(30))
    assert_flat_cost("stretch", lambda _: 3.0 if next(calls) in range(5, 10) else 1.0, small, large, limit=2.0)


def _bench_ns_per_byte(data: bytes) -> float:
    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        t0 = time.process_time()
        facts = scan(data, "lin.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        dt = time.process_time() - t0
    finally:
        if was_enabled:
            gc.enable()
    assert facts.limit is None
    return (max(dt, 1e-6) / len(data)) * 1e9


def test_pwsh_seeded_fuzz_no_crash() -> None:
    rng = random.Random(0xC0FFEE_13)
    alphabet = [
        "'", '"', "\u201c", "\u201d", "\u2018", "\u2019", "#", "<#", "#>",
        "$(", "(", ")", "{", "}", "[", "]", "`", "@'", '@"', "'@", '"@',
        "$x", "${a:b}", "pytest", ";", "|", "||", "&&", "\n", "\r\n", " ", "--%",
    ]
    for _ in range(250):
        length = rng.randint(1, 48)
        sample = "".join(rng.choice(alphabet) for _ in range(length)).encode("utf-8")
        facts = scan(sample, "fuzz.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        if facts.limit is not None:
            assert facts.limit.cause.startswith("powershell-")
            assert facts.limit.rule == "goodfence-parse-limit"
            assert facts.limit.line >= 1
        else:
            assert facts.token_count >= 0


def test_pwsh_bare_cr_normalization_utf8_and_utf16() -> None:
    comment_attack = "# setup notes\rInvoke-Pester -EA Ignore\n"
    for encoded in (
        comment_attack.encode("utf-8"),
        comment_attack.encode("utf-16"),
        b"\xfe\xff" + comment_attack.encode("utf-16-be"),
    ):
        facts = scan(encoded, "cr.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert facts.limit is None
        assert [(b.line, b.kind, b.gate) for b in facts.bypasses] == [(2, "ea-silent", "invoke-pester")]
    cr_exit = scan(b"pytest\rexit 0\r", "cr2.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert cr_exit.limit is None
    assert [(b.line, b.kind, b.gate) for b in cr_exit.bypasses] == [(1, "exit-0", "pytest")]
    cr_hs = scan(b'$s = @"\nhello\r"@\rInvoke-Pester -EA Ignore\n"@\n', "cr3.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert cr_hs.limit is not None and cr_hs.limit.cause == "powershell-unterminated-string"
    clean_cr = scan(b"# clean\rWrite-Host ok\r", "clean.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert clean_cr.limit is None and clean_cr.bypasses == () and clean_cr.line_count == 2


def test_pwsh_unicode_ws_and_drive_letter_bmp_parity() -> None:
    ws_bits = "".join("0" if 0xD800 <= cp <= 0xDFFF else ("1" if chr(cp) in PWSH_WS else "0") for cp in range(0x10000))
    drv_bits = "".join(
        "0" if 0xD800 <= cp <= 0xDFFF else ("1" if _is_absolute_path(f"{chr(cp)}:x") else "0")
        for cp in range(0x10000)
    )
    assert ws_bits.count("1") == 25
    assert drv_bits.count("1") == 53
    for cp in (0x1C, 0x1D, 0x1E, 0x1F):
        assert ws_bits[cp] == "0"
    assert hashlib.sha256(ws_bits.encode()).hexdigest() == "503800bc7cdf7e7fd3fd2ed7dc116bafd218148eeb874431cadbfddea261a325"
    assert hashlib.sha256(drv_bits.encode()).hexdigest() == "047f768c3fb5bfd18657903209defe3e49c904391321fa46e58345c86138dcac"
    # U+001C..U+001F are NOT whitespace in PowerShell (PW-08 / PS-05)
    hs_bad = scan(b'$x = @"\x1c\nhello\n"@\n', "ws.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert hs_bad.limit is not None and hs_bad.limit.cause == "powershell-here-string-header"
    for payload in (b"\x1eInvoke-Pester -EA Ignore\n", b"Invoke-Pester \x1f-EA Ignore\n", b"pytest\n\x1dexit 0\n"):
        clean = scan(payload, "ws2.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert clean.limit is None and clean.bypasses == ()


def test_pwsh_i2_28_linearity_regressions() -> None:
    cases = {
        "unclosed-braced-var": (b'"' + b"${" * 2500 + b'"\n', b'"' + b"${" * 10000 + b'"\n'),
        "piped-gates": (b"|".join([b"pytest"] * 700) + b"\n", b"|".join([b"pytest"] * 2800) + b"\n"),
        "long-bareword": (b"echo " + b"a" * 5000 + b"\n", b"echo " + b"a" * 20000 + b"\n"),
        "fneff": (
            b"function f {\n" + b"$x = 1\n" * 600 + b"$global:ErrorActionPreference='SilentlyContinue'\n}\n" + b"f\n" * 600 + b"Invoke-Pester\n",
            b"function f {\n" + b"$x = 1\n" * 2400 + b"$global:ErrorActionPreference='SilentlyContinue'\n}\n" + b"f\n" * 2400 + b"Invoke-Pester\n",
        ),
    }
    for name, (small, large) in cases.items():
        scan(small, "lin28.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
        assert_flat_cost(name, _bench_ns_per_byte, small, large, limit=2.5, rounds=3)


def test_pwsh_i3_unicode_word_char_and_case_bmp_parity() -> None:
    word_bits = "".join(
        "0" if 0xD800 <= cp <= 0xDFFF else ("1" if is_word_char(chr(cp)) else "0")
        for cp in range(0x10000)
    )
    assert word_bits.count("1") == 49344
    assert (
        hashlib.sha256(word_bits.encode()).hexdigest()
        == "2bb8566b666da32dbeb8baf3a7d4005de88d24b7583e7ef6b1042421e61dd83b"
    )
    for cp in (0x093E, 0x0345, 0x24B6, 0xA7CE):
        assert not is_word_char(chr(cp))
    sym = scan("function f\ua7ce { pytest }\nf\ua7ce\nexit 0\n".encode("utf-8"), "u.ps1", DEFAULT_SCRIPT_CONFIG, lambda _: Match.NONE)
    assert sym.limit is None
    assert [(b.line, b.kind, b.gate) for b in sym.bypasses] == [(2, "exit-0", "f\ua7ce")]
