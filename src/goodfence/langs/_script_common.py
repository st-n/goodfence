"""Frozen v0.13.0 scanner contract shared across Bash, PowerShell, and wiring shards."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Any, ClassVar

from goodfence.model import StatementFact


class MatchKind(Enum):
    NONE = "none"
    ONE = "one"
    MANY = "many"


@dataclass(frozen=True, slots=True)
class Match:
    kind: MatchKind
    path: str | None = None
    NONE: ClassVar[Match]
    MANY: ClassVar[Match]
    @classmethod
    def one(cls, path: str) -> Match: return cls(MatchKind.ONE, path)
    @classmethod
    def ONE(cls, path: str) -> Match: return cls(MatchKind.ONE, path)


Match.NONE = Match(MatchKind.NONE, None)
Match.MANY = Match(MatchKind.MANY, None)
Lookup = Callable[[str], Match]


@dataclass(frozen=True, slots=True)
class FunctionSpan:
    name: str
    line: int
    end_line: int
    body_tokens: int = 0
    statements: tuple[StatementFact, ...] = ()


@dataclass(frozen=True, slots=True)
class SuppressionHit:
    line: int
    kind: str
    lint: str
    target: str = ""


@dataclass(frozen=True, slots=True)
class BypassHit:
    line: int
    kind: str
    gate: str
    enclosing_function: str = ""
    statement: str = ""
    rule: str = "goodfence-gate-bypass-added"


@dataclass(frozen=True, slots=True)
class ImportEdge:
    line: int
    raw: str
    kind: str
    target: str | None = None
    status: str = "resolved"


@dataclass(frozen=True, slots=True)
class ParseLimit:
    cause: str
    line: int
    rule: str = "goodfence-parse-limit"


@dataclass(frozen=True, slots=True)
class ScriptFacts:
    functions: tuple[FunctionSpan, ...] = ()
    suppressions: tuple[SuppressionHit, ...] = ()
    bypasses: tuple[BypassHit, ...] = ()
    edges: tuple[ImportEdge, ...] = ()
    limit: ParseLimit | None = None
    line_count: int = 0
    token_count: int = 0


def snapshot_lookup(paths, *, insensitive: bool) -> Lookup:
    exact, folded = frozenset(paths), {}
    if insensitive:
        for path in exact:
            key = path.lower()
            folded[key] = Match.MANY if key in folded else Match.one(path)
    return lambda path: Match.one(path) if path in exact else (folded.get(path.lower(), Match.NONE) if insensitive else Match.NONE)


def edge_status(edge: ImportEdge) -> str:
    status = getattr(edge.status, "value", edge.status).lower()
    return status if status == "external" else ("path" if status == "resolved" and edge.target else "unresolved")


def edge_form(lang: str, kind: str) -> str:
    if lang == "shell":
        return "shell-source"
    name = kind.lower().replace("_", "-")
    return "ps-using-module" if "using" in name else ("ps-import-module" if ("import" in name or name in ("ipmo", "module")) else "ps-dot-source")


# --- Shell shared AST/structural types & tables (moved from _shell_lex / _shell_gate for headroom) ---

OPENERS: dict[str, str] = {
    "if": "fi", "while": "done", "until": "done", "for": "done", "select": "done",
    "case": "esac", "{": "}", "(": ")",
}
CLOSERS = frozenset(OPENERS.values())
SEGMENTS = frozenset({"then", "else", "elif", "do"})


@dataclass
class SimpleCmd:
    line: int
    words: list[Any] = field(default_factory=list)
    assigns: list[Any] = field(default_factory=list)
    here: list[Any] = field(default_factory=list)
    redir: list[tuple[str, str]] = field(default_factory=list)
    fns: list[str] = field(default_factory=list)
    inline_subs: list[int] | None = None


@dataclass
class Mark:
    mark: str
    line: int
    fn: tuple[str, int] | None = None
    hdr_parts: tuple[str, ...] = ()
    hdr_subs: tuple[int, ...] = ()
    hdr_words: tuple[tuple[str, bool], ...] = ()
    pats: tuple[tuple[str, bool, bool], ...] = ()


Item = SimpleCmd | Mark


@dataclass
class LexResult:
    lists: list[list[Any]]
    comments: list[tuple[int, str, bool]]
    steps: int
    jobs: int
    depth: int
    arith: set[str]
    subs: set[int]
    ambiguous: bool
    top_count: int
    items: list[list[Item]] = field(default_factory=list)


SHELLS = frozenset({"sh", "bash", "dash", "ash", "ksh", "zsh"})
TOOLS = frozenset(
    "pytest py.test tox nox ctest goodfence shellcheck mypy pyright ruff flake8 pylint "
    "eslint tsc jest vitest mocha golangci-lint pre-commit bats gotestsum rspec phpunit".split()
)
SUB: dict[str, frozenset[str]] = {
    k: frozenset(v.split())
    for k, v in {
        "cargo": "test check clippy nextest build deny audit fmt miri",
        "go": "test vet build", "npm": "test t", "pnpm": "test t", "yarn": "test", "bun": "test",
        "make": "test check lint verify ci", "just": "test check lint verify ci",
        "ninja": "test check", "dotnet": "test build", "gradle": "test check build",
        "gradlew": "test check build", "mvn": "test verify", "swift": "test build",
        "bazel": "test", "zig": "test", "xcodebuild": "test", "deno": "test lint check",
    }.items()
}
MULTI_SUB_TOOLS = frozenset({"make", "ninja", "gradle", "gradlew", "mvn", "bazel", "just"})
MODS = frozenset({"pytest", "unittest", "mypy", "ruff", "tox", "nox", "goodfence", "flake8", "pylint", "pyright"})
STEMS = frozenset({"test", "tests", "check", "checks", "gate", "gates", "verify", "lint", "ci", "selftest"})
RUN2 = frozenset({
    ("uv", "run"), ("poetry", "run"), ("pipenv", "run"), ("pdm", "run"), ("hatch", "run"),
    ("npm", "run"), ("pnpm", "run"), ("yarn", "run"), ("bun", "run"), ("pnpm", "exec"),
})
INTERP_RE = re.compile(r"(?:ba|da|z|k)?sh$|python[0-9.]*$|node$|perl$|ruby$|pwsh$")
BUILTIN_PATH_RE = re.compile(r"(?:/usr)?(?:/local)?/s?bin/(?:test|\[|check)$")
EXT_RE = re.compile(r"\.(sh|bash|py|ps1|js|mjs|pl|rb)$")
CMD_V_RE = re.compile(r"-[pvV]*[vV][pvV]*")
SHEBANG_E_RE = re.compile(r"[ \t]-[A-Za-z]*e")
_ASCII_SH_WS = " \t\n\r"
_ASCII_UPPER_TBL = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def ascii_upper(s: str) -> str:
    return s.translate(_ASCII_UPPER_TBL)


def stem_gate(path: str) -> bool:
    """Whole-token stem match on basename only; /usr/bin/test is a builtin."""
    if BUILTIN_PATH_RE.search(path):
        return False
    base = path.rstrip("/").rsplit("/", 1)[-1]
    return bool(STEMS & set(re.split(r"[-_.]", base.lower()))) and ("/" in path or EXT_RE.search(base) is not None)


# --- I2-04 / I2-05: Shared option table for wrappers, shells, and interpreters ---

@dataclass(frozen=True, slots=True)
class OptSpec:
    short_arg: str = ""
    long_arg: frozenset[str] = frozenset()
    skip_assign: bool = False
    pos_skip: int = 0
    split_short: str = ""
    split_long: str = ""
    known_short: str | None = None
    known_long: frozenset[str] | None = None


WRAP_SPECS: dict[str, OptSpec] = {
    "env": OptSpec(
        "uCa", frozenset({"--unset", "--chdir", "--argv0"}), True, 0, "S", "--split-string", "i0vuCaS",
        frozenset({"--ignore-environment", "--null", "--debug", "--unset", "--chdir", "--argv0", "--split-string"}),
    ),
    "sudo": OptSpec(
        "ughpCTrtUDR",
        frozenset({"--user", "--group", "--host", "--prompt", "--close-from", "--command-timeout",
                   "--role", "--type", "--other-user", "--chdir", "--chroot"}), True,
    ),
    "timeout": OptSpec("sk", frozenset({"--signal", "--kill-after"}), False, 1),
    "nice": OptSpec("n", frozenset({"--adjustment"})),
    "ionice": OptSpec("cnp", frozenset({"--class", "--classdata", "--pid"})),
    "stdbuf": OptSpec("ioe", frozenset({"--input", "--output", "--error"})),
    "xargs": OptSpec("InPLdasE", frozenset({"--replace", "--max-args", "--max-procs", "--max-lines",
                                            "--delimiter", "--arg-file", "--max-chars", "--eof", "--process-slot-var"})),
    "exec": OptSpec("a"), "doas": OptSpec("uC"),
    "command": OptSpec(), "builtin": OptSpec(), "busybox": OptSpec(),
    "flock": OptSpec("wEc", frozenset({"--timeout", "--wait", "--conflict-exit-code", "--command"}), False, 1),
    "taskset": OptSpec(pos_skip=1), "chrt": OptSpec(pos_skip=1),
    "time": OptSpec("fo", frozenset({"--format", "--output"})),
    "nohup": OptSpec(), "setsid": OptSpec(), "xvfb-run": OptSpec(), "caffeinate": OptSpec(),
}

_ENV_ASSIGN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_ASCII_WS_RE = re.compile(r"[ \t\r]+")


def _match_long_opt(name: str, spec: OptSpec) -> str:
    """Match GNU long option by exact spelling or unique/value-bearing prefix."""
    if spec.split_long and name == spec.split_long:
        return "split"
    if name in spec.long_arg:
        return "arg"
    all_opts = (spec.known_long or frozenset()) | spec.long_arg | ({spec.split_long} if spec.split_long else frozenset())
    if name in all_opts or len(name) <= 2:
        return "flag"
    hits = [o for o in all_opts if o.startswith(name)]
    if spec.split_long and hits == [spec.split_long]:
        return "split"
    if any(h in spec.long_arg or h == spec.split_long for h in hits):
        return "arg"
    return "flag"


def split_ascii_ws(s: str) -> list[str]:
    """Split on ASCII spaces/tabs/CR only for exact Python/Rust parity."""
    return [p for p in _ASCII_WS_RE.split(s) if p]


def _splice_split(rem: list[tuple[str, bool]], idx: int, text: str | None, span: int, splits: int) -> tuple[bool, int, int]:
    if text is not None and splits < 8:
        rem[idx : idx + span] = [(t, False) for t in split_ascii_ws(text)]
        return True, splits + 1, 0
    return False, splits, span


def dialect_from_shebang(src: str) -> str:
    first = src.split("\n", 1)[0]
    toks = split_ascii_ws(first[2:]) if first.startswith("#!") else []
    rem, clean = strip_wrappers([(t, False) for t in toks], strict=True) if toks else ([], False)
    if not clean or not rem:
        return "either"
    base = rem[0][0].rsplit("/", 1)[-1]
    return "bash" if base == "bash" else ("sh" if base in ("sh", "dash", "ash") else "either")


def strip_wrappers(words: list[tuple[str, bool]], *, strict: bool = False) -> tuple[list[tuple[str, bool]], bool]:
    """Strip wrapper commands using WRAP_SPECS; returns (remaining, clean_for_strict_dialect)."""
    cur, clean = list(words), True
    for _ in range(32):
        if not cur or cur[0][1]:
            break
        base = cur[0][0].rsplit("/", 1)[-1]
        spec = WRAP_SPECS.get(base)
        if spec is None:
            break
        rem, idx, splits = cur[1:], 0, 0
        flock_cmd: tuple[str, bool] | None = None
        k_short = spec.short_arg if spec.known_short is None else spec.known_short
        k_long = spec.long_arg if spec.known_long is None else spec.known_long
        while idx < len(rem):
            val, dyn = rem[idx]
            if dyn or val == "--":
                idx += int(not dyn and val == "--")
                break
            if base == "env" and val == "-":
                idx += 1
                continue
            if not val.startswith("-") or val == "-":
                break
            if base == "command" and CMD_V_RE.fullmatch(val):
                return [], False
            if val.startswith("--"):
                name, sep, rhs = val.partition("=")
                kind = _match_long_opt(name, spec)
                if strict and name not in k_long:
                    clean = False
                if kind == "split":
                    text = rhs if sep else (rem[idx + 1][0] if idx + 1 < len(rem) and not rem[idx + 1][1] else None)
                    ok, splits, step = _splice_split(rem, idx, text, 1 if sep else min(2, len(rem) - idx), splits)
                    clean &= ok
                    idx += step
                    continue
                if kind == "arg":
                    if base == "flock" and "--command".startswith(name) and len(name) > 2:
                        flock_cmd = (rhs, False) if sep else (rem[idx + 1] if idx + 1 < len(rem) else None)
                    if not sep:
                        clean &= idx + 1 < len(rem)
                        idx += min(2, len(rem) - idx)
                    else:
                        idx += 1
                else:
                    idx += 1
                continue
            cluster, step = val[1:], 1
            for pos, ch in enumerate(cluster):
                if strict and ch not in k_short:
                    clean = False
                if spec.split_short and ch == spec.split_short:
                    tail = cluster[pos + 1 :]
                    text = tail or (rem[idx + 1][0] if idx + 1 < len(rem) and not rem[idx + 1][1] else None)
                    ok, splits, step = _splice_split(rem, idx, text, 1 if tail else min(2, len(rem) - idx), splits)
                    clean &= ok
                    break
                if ch in spec.short_arg:
                    if base == "flock" and ch == "c":
                        tail = cluster[pos + 1 :]
                        flock_cmd = (tail, False) if tail else (rem[idx + 1] if idx + 1 < len(rem) else None)
                    if pos == len(cluster) - 1:
                        clean &= idx + 1 < len(rem)
                        step = min(2, len(rem) - idx)
                    break
            idx += step
        if spec.skip_assign:
            while idx < len(rem) and _ENV_ASSIGN_RE.match(rem[idx][0]) is not None:
                idx += 1
        if spec.pos_skip > 0:
            clean &= idx + spec.pos_skip <= len(rem)
            idx = min(len(rem), idx + spec.pos_skip)
        if base == "flock":
            if flock_cmd is not None:
                cur = [("sh", False), ("-c", False), flock_cmd]
                continue
            if idx < len(rem) and not rem[idx][1]:
                f0, sep, rhs = rem[idx][0].partition("=")
                if f0 == "-c" or (f0.startswith("--") and len(f0) > 2 and "--command".startswith(f0)):
                    arg = (rhs, False) if sep else (rem[idx + 1] if idx + 1 < len(rem) else None)
                    if arg is not None:
                        cur = [("sh", False), ("-c", False), arg]
                        continue
        cur = rem[idx:]
    return cur, clean


def parse_shell_cmd(args: list[tuple[str, bool]]) -> tuple[bool, bool, tuple[str, bool] | None]:
    """Parse sh/bash/dash/ash/ksh/zsh options; return (has_c, has_s, first_positional)."""
    has_c = has_s = False
    i, n = 0, len(args)
    while i < n:
        val, dyn = args[i]
        if dyn:
            break
        if val in ("--", "-"):
            i += 1
            break
        if val.startswith("--"):
            i += 2 if ("=" not in val and val in ("--rcfile", "--init-file") and i + 1 < n) else 1
        elif len(val) > 1 and val[0] in "-+":
            sign, cluster, step = val[0], val[1:], 1
            for pos, ch in enumerate(cluster):
                if ch in "oO":
                    step = 2 if pos == len(cluster) - 1 and i + 1 < n else 1
                    break
                if sign == "-" and ch == "c":
                    has_c = True
                elif sign == "-" and ch == "s":
                    has_s = True
            i += step
        else:
            break
    return has_c, has_s, (args[i] if i < n else None)


# --- A2: Exit status mod 256 & 64-bit wrapping precedence-climbing arithmetic ---

_ASCII_WS = " \t\n\r\x0b\x0c"
_ARITH_PREC: dict[str, int] = {
    ",": 1, "||": 3, "&&": 4, "|": 5, "^": 6, "&": 7,
    "==": 8, "!=": 8, "<=": 9, ">=": 9, "<": 9, ">": 9,
    "<<": 10, ">>": 10, "+": 11, "-": 11, "*": 12, "/": 12, "%": 12, "**": 13,
}
_ARITH_OP3 = frozenset({"<<=", ">>="})
_ARITH_OP2 = frozenset({
    "**", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "++", "--",
    "+=", "-=", "*=", "/=", "%=", "&=", "^=", "|=",
})
_ARITH_OP1 = frozenset("()?:,+-*/%!~&|^<>=")
_MAX_I64_POS, _MAX_I64_NEG = "9223372036854775807", "9223372036854775808"
_PARAM_DEF_RE = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)(:-|:=|-|=)([^}$`\"'\\]*)\}$")


def parse_signed_dec_i64(raw: str) -> int | None:
    s = raw.strip(_ASCII_WS)
    neg = False
    if s and s[0] in "+-":
        neg, s = s[0] == "-", s[1:]
    if not s or not all("0" <= ch <= "9" for ch in s):
        return None
    sig = s.lstrip("0")
    if not sig:
        return 0
    lim = _MAX_I64_NEG if neg else _MAX_I64_POS
    if len(sig) > 19 or (len(sig) == 19 and sig > lim):
        return None
    acc = 0
    for ch in sig:
        acc = acc * 10 + (ord(ch) - 48)
    return -acc if neg else acc


def exit_is_zero_str(raw: str) -> bool:
    v = parse_signed_dec_i64(raw)
    return v is not None and (v & 0xFF) == 0


def _i64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    return v - 0x10000000000000000 if v >= 0x8000000000000000 else v


def _parse_radix_wrap(digits: str, radix: int) -> int | None:
    if not digits:
        return None
    acc = 0
    for ch in digits:
        o = ord(ch)
        d = (o - 48) if 48 <= o <= 57 else ((o - 87) if 97 <= o <= 102 else ((o - 55) if 65 <= o <= 70 else 99))
        if d >= radix:
            return None
        acc = (acc * radix + d) & 0xFFFFFFFFFFFFFFFF
    return _i64(acc)


def parse_arith_int(tok: str) -> int | None:
    if not tok or "#" in tok or "_" in tok:
        return None
    if tok.startswith(("0x", "0X")):
        return _parse_radix_wrap(tok[2:], 16)
    return _parse_radix_wrap(tok, 8) if len(tok) > 1 and tok[0] == "0" else _parse_radix_wrap(tok, 10)


def parse_signed_arith_int(raw: str) -> int | None:
    s = raw.strip(_ASCII_WS)
    if s and s[0] == "+":
        return parse_arith_int(s[1:])
    if s and s[0] == "-":
        v = parse_arith_int(s[1:])
        return _i64(-v) if v is not None else None
    return parse_arith_int(s)


def _pow_i64(base: int, exp: int) -> int | None:
    if exp < 0:
        return None
    res, b, e = 1, base & 0xFFFFFFFFFFFFFFFF, exp
    while e > 0:
        if e & 1:
            res = (res * b) & 0xFFFFFFFFFFFFFFFF
        b, e = (b * b) & 0xFFFFFFFFFFFFFFFF, e >> 1
    return _i64(res)


def _apply_arith_op(op: str, lv: int, rv: int) -> int | None:
    if op == ",":
        return rv
    if op == "**":
        return _pow_i64(lv, rv)
    if op in ("<<", ">>"):
        return _i64(lv << (rv & 63)) if op == "<<" else (lv >> (rv & 63))
    if op in ("/", "%"):
        if rv == 0:
            return None
        if lv == -0x8000000000000000 and rv == -1:
            return lv if op == "/" else 0
        q = abs(lv) // abs(rv)
        q = -q if (lv < 0) != (rv < 0) else q
        return _i64(q if op == "/" else lv - q * rv)
    if op in ("==", "!=", "<=", ">=", "<", ">"):
        return int(lv == rv if op == "==" else lv != rv if op == "!=" else lv <= rv if op == "<=" else lv >= rv if op == ">=" else lv < rv if op == "<" else lv > rv)
    return _i64({"|": lv | rv, "^": lv ^ rv, "&": lv & rv, "+": lv + rv, "-": lv - rv, "*": lv * rv}[op])


_TOKL_RE = re.compile(r"[ \t\n\r\x0b\x0c]+|<<=|>>=|\*\*|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--|[+\-*/%&^|]=|[()?:,+\-*/%!~&|^<>=]|[0-9][A-Za-z0-9_#]*|\$?[A-Za-z_][A-Za-z0-9_]*|.")


def _tok_arith(expr: str) -> list[tuple[str, Any]] | None:
    toks: list[tuple[str, Any]] = []
    for m in _TOKL_RE.finditer(expr):
        s = m.group(0)
        if s[0] in _ASCII_WS:
            continue
        if len(toks) >= 512:
            return None
        if "0" <= s[0] <= "9":
            if (v := parse_arith_int(s)) is None:
                return None
            toks.append(("N", v))
        elif s[0] == "$" or (s[0].isascii() and (s[0].isalpha() or s[0] == "_")):
            if s == "$":
                return None
            toks.append(("I", s[1:] if s[0] == "$" else s))
        elif s in _ARITH_OP3 or s in _ARITH_OP2 or s in _ARITH_OP1:
            toks.append(("O", s))
        else:
            return None
    return toks


def eval_arith_i64(expr: str, scalars: dict[str, str | None] | None = None) -> int | None:
    """Evaluate a Bash arithmetic expression with 64-bit wrapping precedence climbing."""
    toks = _tok_arith(expr)
    if not toks:
        return None
    n, pos = len(toks), [0]

    def p_unary(d: int, live: bool) -> tuple[bool, int | None]:
        if d > 64 or pos[0] >= n:
            return False, None
        k, v = toks[pos[0]]
        if k == "O" and v in ("+", "-", "!", "~"):
            pos[0] += 1
            ok, r = p_unary(d + 1, live)
            return (ok, None) if (not ok or r is None) else (True, r if v == "+" else _i64(-r) if v == "-" else _i64(~r) if v == "~" else int(r == 0))
        if k == "O" and v == "(":
            pos[0] += 1
            ok, r = p_expr(1, d + 1, live)
            if not ok or pos[0] >= n or toks[pos[0]] != ("O", ")"):
                return False, None
            pos[0] += 1
            return True, r
        if k in ("N", "I"):
            pos[0] += 1
            return (True, None) if not live else ((True, v) if k == "N" else (True, parse_signed_arith_int(scalars[v]) if (scalars and scalars.get(v) is not None) else None))
        return False, None

    def p_expr(min_p: int, d: int, live: bool) -> tuple[bool, int | None]:
        ok, lv = p_unary(d, live)
        while ok and pos[0] < n and toks[pos[0]][0] == "O":
            op = toks[pos[0]][1]
            if op == "?":
                if 2 < min_p:
                    break
                pos[0] += 1
                ok1, tv = p_expr(1, d + 1, live and lv is not None and lv != 0)
                if not ok1 or pos[0] >= n or toks[pos[0]] != ("O", ":"):
                    return False, None
                pos[0] += 1
                ok2, ev = p_expr(2, d + 1, live and lv is not None and lv == 0)
                if not ok2:
                    return False, None
                lv = (tv if lv != 0 else ev) if (live and lv is not None) else None
                continue
            prec = _ARITH_PREC.get(op)
            if prec is None or prec < min_p:
                break
            pos[0] += 1
            if op in ("&&", "||"):
                short = live and lv is not None and ((op == "&&" and lv == 0) or (op == "||" and lv != 0))
                ok2, rv = p_expr(prec + 1, d + 1, live and lv is not None and not short)
                if not ok2:
                    return False, None
                lv = int(lv != 0) if short else (int(rv != 0) if (live and lv is not None and rv is not None) else None)
            else:
                ok2, rv = p_expr(prec if op == "**" else prec + 1, d + 1, live)
                if not ok2:
                    return False, None
                lv = _apply_arith_op(op, lv, rv) if (live and lv is not None and rv is not None) else None
        return ok, lv

    ok, res = p_expr(1, 0, True)
    return res if ok and pos[0] == n else None


def simple_var_ref(word: Any) -> str | None:
    if not word.dyn or word.val != "\0" or len(word.parts) != 1 or word.subs or word.arith:
        return None
    name = word.parts[0]
    raw = word.raw[1:-1] if len(word.raw) >= 2 and word.raw[0] == '"' and word.raw[-1] == '"' else word.raw
    return name if raw in ("$" + name, "${" + name + "}") else None


def resolve_static_word(word: Any, scalars: dict[str, str | None]) -> str | None:
    if not word.dyn:
        return str(word.val)
    if (name := simple_var_ref(word)) is not None:
        return scalars.get(name)
    if word.val == "\0" and len(word.arith) == 1 and not word.subs and not word.parts:
        val = eval_arith_i64(word.arith[0], scalars)
        return str(val) if val is not None else None
    if word.val == "\0" and len(word.parts) == 1 and not word.subs and not word.arith:
        raw = word.raw[1:-1] if len(word.raw) >= 2 and word.raw[0] == '"' and word.raw[-1] == '"' else word.raw
        if (m := _PARAM_DEF_RE.match(raw)) is not None:
            vname, op, dflt = m.groups()
            if vname in scalars:
                cur = scalars[vname]
                return None if cur is None else (dflt if (cur == "" and op.startswith(":")) else cur)
            return dflt
    return None


def exit_class(word: Any, scalars: dict[str, str | None]) -> str:
    val = resolve_static_word(word, scalars)
    return "unknown" if val is None else ("zero" if exit_is_zero_str(val) else "nonzero")


def fmt_node(node: Any, limit: int = 200) -> str:
    if isinstance(node, SimpleCmd):
        return " ".join([a.raw for a in node.assigns] + [w.raw for w in node.words])[:limit]
    inner, used = [], 0
    for seg in node.segs:
        for ao in seg:
            part = fmt_ao(ao, limit)
            inner.append(part)
            used += len(part) + 2
            if used >= limit:
                break
        if used >= limit:
            break
    body = "; ".join(inner)
    if node.open_tok in ("{", "("):
        o, c = ("{ ", "; }") if node.open_tok == "{" else ("( ", " )")
        return ((o + body + c) if body else f"{node.open_tok} {node.close_tok}")[:limit]
    return f"{node.open_tok} {body} {node.close_tok}".strip()[:limit]


def fmt_ao(ao: list[tuple[str, bool, list[Any]]], limit: int = 200) -> str:
    return " ".join(
        ((op + " ") if idx > 0 and op else "") + ("! " if neg else "") + " | ".join(fmt_node(c, limit) for c in pipe)
        for idx, (op, neg, pipe) in enumerate(ao)
    )[:limit]


def set_flags(w: list[str]) -> tuple[bool | None, bool | None]:
    e = p = None
    k = 0
    while k < len(w):
        a = w[k]
        if a[:1] in "+-" and len(a) > 1:
            on = a[0] == "-"
            e = on if "e" in a[1:] else e
            if "o" in a[1:] and k + 1 < len(w):
                k += 1
                e, p = (on if w[k] == "errexit" else e), (on if w[k] == "pipefail" else p)
        k += 1
    return e, p


def shopt_flags(w: list[str]) -> tuple[bool | None, bool | None]:
    has_o, mode, names, i = False, None, [], 0
    while i < len(w):
        a = w[i]
        if a == "--":
            names.extend(w[i + 1 :])
            break
        if a.startswith("-") and len(a) > 1:
            has_o |= "o" in a[1:]
            mode = True if "s" in a[1:] else (False if "u" in a[1:] else mode)
        else:
            names.append(a)
        i += 1
    return ((mode if "errexit" in names else None), (mode if "pipefail" in names else None)) if (has_o and mode is not None) else (None, None)
