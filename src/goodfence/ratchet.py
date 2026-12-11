"""File-size limits, dated waiver expiry enforcement, and 7-language lexing diff test-skip detector."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import ast
import datetime
import io
import re
import tokenize
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from goodfence.cycles import evaluate_scan_warnings as evaluate_scan_warnings
from goodfence.langs._cfamily import Tok, lex_cfamily, match_delim
from goodfence.langs._cfamily_lex import TYPESCRIPT_EXTS
from goodfence.langs.cpp import CPP_EXTS
from goodfence.langs.csharp import CSHARP_EXTS, _qualified_name, attribute_name_start
from goodfence.langs.jsts import JSTS_EXTS, JSX_EXTS
from goodfence.langs.mobile import MOBILE_EXTS
from goodfence.langs.python import PYTHON_EXTS
from goodfence.langs.rust import RustToken, lex_rust
from goodfence.layer_config import LAYER_ALL_RULE_IDS, LAYER_RULE_INTEGRITY, LAYER_RULE_STALE, parse_layer_waivers
from goodfence.model import Finding, LayerKey, LayerRule

WAIVERS_REL = ".goodfence/waivers.toml"

DEFAULT_WARN_LINES = 1200
DEFAULT_HARD_FAIL_LINES = 2500

# Rules that can NEVER be waived by `.goodfence/waivers.toml`.
NON_WAIVABLE_RULES: frozenset[str] = frozenset(
    {
        "goodfence-variant-unsigned-new",
        "goodfence-waiver-expired",
        "goodfence-baseline-invalid",
        "goodfence-policy-mixed",
        "goodfence-policy-alias",
        "goodfence-policy-drift",
        "goodfence-bootstrap-inconsistent",
        "goodfence-detector-migration",
        LAYER_RULE_INTEGRITY,
        LAYER_RULE_STALE,
    }
)

_REPRODUCER_RE = re.compile(r"reproducer\s*:", re.IGNORECASE)
_BARE_CR_RE = re.compile(r"\r(?!\n)")
_LEXED_EXTS = PYTHON_EXTS | CSHARP_EXTS | MOBILE_EXTS | {".rs"} | JSTS_EXTS | CPP_EXTS


@dataclass(frozen=True)
class Waiver:
    """One dated `[[waiver]]` entry from `.goodfence/waivers.toml`."""

    id: str
    rule: str
    reason: str
    expires: datetime.date
    symbol: str = "*"
    row_index: int = 0


def load_and_check_waivers(
    waivers_text: str | None,
    *,
    as_of: datetime.date,
    waivers_raw: list[dict[str, Any]] | None = None,
    waiver_indices: Sequence[int] | None = None,
    layer_rules: Sequence[LayerRule] = (),
    layer_edges: frozenset[LayerKey] = frozenset(),
) -> tuple[list[Waiver], list[Finding]]:
    """Parses `.goodfence/waivers.toml` (or validates pre-parsed `waivers_raw`), enforces `expires`, and hard-fails expired entries."""
    findings: list[Finding] = []
    if waivers_raw is not None:
        entries: Any = waivers_raw
    else:
        if waivers_text is None:
            return [], []
        try:
            doc = tomllib.loads(waivers_text)
        except Exception as exc:
            findings.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, WAIVERS_REL, "valid TOML", str(exc), anchor=f"{WAIVERS_REL}\x00toml")
            )
            return [], findings

        if not isinstance(doc, dict):
            findings.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, WAIVERS_REL, "TOML table", "non-table root", anchor=f"{WAIVERS_REL}\x00root")
            )
            return [], findings

        entries = doc.get("waiver", [])
        if not isinstance(entries, list):
            findings.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, "waiver", "array of tables", type(entries).__name__, anchor=f"{WAIVERS_REL}\x00waiver")
            )
            return [], findings

    layer_rows = {}
    if any(isinstance(row, dict) and str(row.get("rule", "")).strip() in LAYER_ALL_RULE_IDS for row in entries):
        coverage, errors = parse_layer_waivers(layer_rules, layer_edges, entries)
        for error in errors:
            findings.append(Finding(
                "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, "layer waiver",
                "valid exact layer waiver", error, anchor=error,
            ))
        if not errors:
            layer_rows = {pos: expiry for _, expiry, pos in coverage.values()}

    active: list[Waiver] = []
    for pos, row in enumerate(entries):
        idx = (
            waiver_indices[pos]
            if (waivers_raw is not None and waiver_indices is not None and pos < len(waiver_indices))
            else pos
        )
        if not isinstance(row, dict):
            findings.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, f"waiver[{idx}]", "table", type(row).__name__, anchor=f"{idx}\x00")
            )
            continue
        wid = row.get("id")
        rule = row.get("rule")
        reason = row.get("reason")
        exp_raw = row.get("expires")
        sym = row.get("symbol", "*")
        wid_s = wid.strip() if isinstance(wid, str) else ""
        if not all(isinstance(v, str) and v.strip() for v in (wid, rule, reason, exp_raw, sym)):
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, f"waiver[{idx}]",
                    "non-empty strings id, rule, reason, expires", "missing or invalid field",
                    anchor=f"{idx}\x00{wid_s}",
                )
            )
            continue
        if rule.strip() in LAYER_ALL_RULE_IDS:
            if pos not in layer_rows:
                continue
            exp_date = layer_rows[pos]
        else:
            try:
                exp_date = datetime.date.fromisoformat(exp_raw.strip())
            except ValueError:
                findings.append(
                    Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, wid, "YYYY-MM-DD", exp_raw, anchor=f"{idx}\x00{wid_s}")
                )
                continue

        if rule.strip() in NON_WAIVABLE_RULES:
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, wid,
                    "waivable rule", rule.strip(), "rule is non-waivable",
                    anchor=f"{idx}\x00{wid_s}",
                )
            )
            continue

        if exp_date < as_of:
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-waiver-expired", WAIVERS_REL, 1, wid,
                    f">= {as_of.isoformat()}", exp_date.isoformat(),
                    f"expired waiver for rule `{rule.strip()}`: re-tighten or renew",
                    anchor=f"{idx}\x00{wid_s}",
                )
            )
            continue

        active.append(Waiver(id=wid.strip(), rule=rule.strip(), reason=reason.strip(), expires=exp_date, symbol=sym.strip(), row_index=idx))

    return active, findings


def apply_waivers_tracked(
    raw_findings: list[Finding], active_waivers: list[Waiver], *,
    layer_rules: Sequence[LayerRule] = (),
    layer_edges: frozenset[LayerKey] = frozenset(),
    as_of: datetime.date | None = None,
) -> tuple[list[Finding], list[str], set[str]]:
    """Filters waivable findings covered by an active, non-expired waiver and returns used waiver IDs."""
    remaining: list[Finding] = []
    notes: list[str] = []
    used_ids: set[str] = set()
    exact = {}
    if layer_rules and any(w.rule in LAYER_ALL_RULE_IDS for w in active_waivers):
        coverage, errors = parse_layer_waivers(layer_rules, layer_edges, active_waivers)
        today = as_of or datetime.date.today()
        if not errors:
            exact = {
                (active_waivers[pos].rule, key.canonical_json()): active_waivers[pos]
                for key, (_, expiry, pos) in coverage.items() if expiry >= today
            }
    for f in raw_findings:
        if f.rule in NON_WAIVABLE_RULES or f.severity != "HARD FAIL":
            remaining.append(f)
            continue
        if f.rule in LAYER_ALL_RULE_IDS:
            matched = exact.get((f.rule, f.symbol))
        else:
            matched = next(
                (w for w in active_waivers if w.rule == f.rule and (w.symbol == "*" or w.symbol == f.symbol)),
                None,
            )
        if matched is not None:
            used_ids.add(matched.id)
            notes.append(f"[WAIVED] {f.rule} ({f.symbol}) by waiver `{matched.id}` (expires {matched.expires.isoformat()})")
        else:
            remaining.append(f)
    return remaining, notes, used_ids


def evaluate_file_sizes(
    file_line_counts: dict[str, int],
    *,
    warn_lines: int = DEFAULT_WARN_LINES,
    hard_fail_lines: int = DEFAULT_HARD_FAIL_LINES,
) -> list[Finding]:
    """Checks source files against soft warning and hard-fail line-count backstops."""
    findings: list[Finding] = []
    for rel, lines in sorted(file_line_counts.items()):
        if lines > hard_fail_lines:
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-file-size-limit", rel, 1, rel,
                    f"<= {hard_fail_lines} lines", f"{lines} lines",
                    "split along real stage seams instead of growing monoliths",
                    anchor=f"{rel}\x00fail",
                )
            )
        elif lines > warn_lines:
            findings.append(
                Finding(
                    "WARN", "goodfence-file-size-warn", rel, 1, rel,
                    f"<= {warn_lines} lines", f"{lines} lines",
                    "approaching hard-fail file-size limit",
                    anchor=f"{rel}\x00warn",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# 7-language lexing diff test-skip detector
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _SkipHit:
    label: str
    lines: frozenset[int] | None  # None covers the entire file.
    snippet: str
    exempt: bool
    supports_reproducer: bool = True


def _synthesize_source(added_lines: list[tuple[int, str]]) -> str:
    if not added_lines:
        return ""
    max_ln = max(ln for ln, _ in added_lines)
    buf = [""] * max_ln
    for ln, txt in added_lines:
        if 1 <= ln <= max_ln:
            buf[ln - 1] = txt
    return "\n".join(buf) + "\n"


def _match_rust_delim(toks: list[RustToken], open_idx: int) -> int:
    open_ch = toks[open_idx].raw
    close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
    depth = 0
    for idx in range(open_idx, len(toks)):
        depth += (toks[idx].raw == open_ch) - (toks[idx].raw == close_ch)
        if depth == 0:
            return idx
    return len(toks) - 1


def _has_reproducer_in_str_tokens(toks: list[Tok] | list[RustToken], *, stop_at_brace: bool = False) -> bool:
    """Checks for `reproducer:` strictly inside string literal tokens (never comments or test bodies)."""
    brace_depth = 0
    for tok in toks:
        if stop_at_brace:
            if tok.raw == "{":
                brace_depth += 1
                continue
            if tok.raw == "}":
                brace_depth = max(0, brace_depth - 1)
                continue
            if brace_depth > 0:
                continue
        if tok.kind == "STR" and _REPRODUCER_RE.search(tok.raw):
            return True
    return False


def _snippet_from_tokens(toks: Sequence[Tok] | Sequence[RustToken]) -> str:
    return " ".join(t.raw for t in toks)[:80]


def _token_lines(toks: Sequence[Tok] | Sequence[RustToken], *, use_end_line: bool = False) -> frozenset[int]:
    if use_end_line:
        return frozenset(ln for t in toks for ln in range(t.line, max(t.line, t.end) + 1))
    return frozenset(ln for t in toks for ln in range(t.line, t.line + t.raw.count("\n") + 1))


def _split_top_level_commas(toks: Sequence[Any]) -> list[list[Any]]:
    parts: list[list[Any]] = []
    cur: list[Any] = []
    depth = 0
    for tok in toks:
        r = tok.raw
        if r in ("(", "[", "{"):
            depth += 1
        elif r in (")", "]", "}"):
            depth = max(0, depth - 1)
        if r == "," and depth == 0:
            if cur:
                parts.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        parts.append(cur)
    return parts


def _read_dotted_ident(toks: Sequence[Tok], start: int) -> tuple[tuple[str, ...], int]:
    """Reads `IDENT (. IDENT)*` starting at `start`; returns `(chain, next_index)`."""
    n = len(toks)
    if start >= n or toks[start].kind != "IDENT":
        return (), start
    names = [toks[start].raw]
    j = start + 1
    while j + 1 < n and toks[j].raw == "." and toks[j + 1].kind == "IDENT":
        names.append(toks[j + 1].raw)
        j += 2
    return tuple(names), j


_PY_FSTRING_MIDDLE = getattr(tokenize, "FSTRING_MIDDLE", None)


def _scan_python_skips(src: str) -> list[_SkipHit]:
    """Tokenizes Python source via `tokenize` (incl. 3.12+ f-strings) and matches structural skip forms."""
    toks: list[Tok] = []
    try:
        for t in tokenize.generate_tokens(io.StringIO(src).readline):
            if t.type in (
                tokenize.COMMENT,
                tokenize.NL,
                tokenize.NEWLINE,
                tokenize.INDENT,
                tokenize.DEDENT,
                tokenize.ENCODING,
                tokenize.ENDMARKER,
            ):
                continue
            if t.type == tokenize.STRING or (_PY_FSTRING_MIDDLE is not None and t.type == _PY_FSTRING_MIDDLE):
                kind = "STR"
            elif t.type == tokenize.NAME:
                kind = "IDENT"
            else:
                kind = "OP"
            toks.append(Tok(kind, t.string, t.start[0], t.start[1], t.end[0]))
    except (tokenize.TokenError, SyntaxError):
        try:
            ast.parse(src)
        except SyntaxError:
            pass
        else:
            return [_SkipHit(
                "Python tokenization failed", None,
                "valid Python source could not be scanned for test skips", False, supports_reproducer=False,
            )]

    n = len(toks)
    skip_decorator_chains = (
        ("pytest", "mark", "skip"),
        ("pytest", "mark", "skipif"),
        ("pytest", "mark", "xfail"),
        ("mark", "skip"),
        ("mark", "skipif"),
        ("mark", "xfail"),
        ("unittest", "skip"),
        ("unittest", "skipIf"),
        ("unittest", "skipUnless"),
        ("unittest", "expectedFailure"),
    )

    imported_skip_decs: set[str] = set()
    imported_skip_calls: set[str] = set()
    imported_mark_names: set[str] = set()
    imported_skiptest: set[str] = set()
    import_spans: list[tuple[int, int]] = []

    # Pass 1: collect imported skip symbols & simple module-level aliases
    k = 0
    while k < n:
        if toks[k].kind == "IDENT" and toks[k].raw == "from":
            mod_start = k + 1
            while mod_start < n and toks[mod_start].raw == ".":
                mod_start += 1
            mod_chain, imp_idx = _read_dotted_ident(toks, mod_start)
            if imp_idx < n and toks[imp_idx].kind == "IDENT" and toks[imp_idx].raw == "import":
                j = imp_idx + 1
                in_paren = j < n and toks[j].raw == "("
                if in_paren:
                    end_p = match_delim(toks, j)
                    items_toks = toks[j + 1 : end_p]
                    span_end = end_p + 1
                else:
                    # Read `name [as alias] (, name [as alias])*`
                    end_j = j
                    while end_j < n and toks[end_j].kind == "IDENT":
                        end_j += 1
                        if end_j + 1 < n and toks[end_j].kind == "IDENT" and toks[end_j].raw == "as" and toks[end_j + 1].kind == "IDENT":
                            end_j += 2
                        if end_j < n and toks[end_j].raw == ",":
                            end_j += 1
                            continue
                        break
                    items_toks = toks[j:end_j]
                    span_end = end_j
                import_spans.append((k, span_end))
                mod_name = ".".join(mod_chain)
                for item in _split_top_level_commas(items_toks):
                    if not item or item[0].kind != "IDENT":
                        continue
                    orig = item[0].raw
                    local = item[2].raw if len(item) >= 3 and item[1].raw == "as" and item[2].kind == "IDENT" else orig
                    if mod_name == "unittest" or mod_name.startswith("unittest."):
                        if orig in ("skip", "skipIf", "skipUnless", "expectedFailure"):
                            imported_skip_decs.add(local)
                        elif orig == "SkipTest":
                            imported_skiptest.add(local)
                    elif mod_name == "pytest" or mod_name.startswith("pytest."):
                        if orig in ("skip", "xfail"):
                            imported_skip_calls.add(local)
                        elif orig == "mark":
                            imported_mark_names.add(local)
                k = span_end
                continue
        if (
            toks[k].kind == "IDENT"
            and k + 2 < n
            and toks[k + 1].raw == "="
            and toks[k + 2].kind == "IDENT"
        ):
            rhs_chain, rhs_end = _read_dotted_ident(toks, k + 2)
            if any(rhs_chain == sc or rhs_chain[-len(sc) :] == sc for sc in skip_decorator_chains) and (
                rhs_end >= n or toks[rhs_end].raw != "("
            ):
                imported_skip_decs.add(toks[k].raw)
        k += 1

    def _is_skip_chain(chain_t: tuple[str, ...]) -> bool:
        if any(chain_t == sc or chain_t[-len(sc) :] == sc for sc in skip_decorator_chains):
            return True
        if len(chain_t) >= 2 and chain_t[-2] in imported_mark_names and chain_t[-1] in ("skip", "skipif", "xfail"):
            return True
        return False

    import_skip_idx: set[int] = {idx for lo, hi in import_spans for idx in range(lo, hi)}
    hits: list[_SkipHit] = []
    i = 0
    while i < n:
        if i in import_skip_idx:
            i += 1
            continue

        # 1. Decorator: `@ <dotted chain> [(...)]`
        if toks[i].raw == "@" and i + 1 < n and toks[i + 1].kind == "IDENT":
            chain_t, j = _read_dotted_ident(toks, i + 1)
            is_dec = _is_skip_chain(chain_t) or (len(chain_t) == 1 and chain_t[0] in imported_skip_decs)
            if is_dec:
                end_idx = j - 1
                arg_toks: list[Tok] = []
                if j < n and toks[j].raw == "(":
                    close_p = match_delim(toks, j)
                    arg_toks = toks[j + 1 : close_p]
                    end_idx = close_p
                span_toks = toks[i : end_idx + 1]
                exempt = _has_reproducer_in_str_tokens(arg_toks)
                hits.append(_SkipHit("Python pytest/unittest skip", _token_lines(span_toks, use_end_line=True), _snippet_from_tokens(span_toks), exempt))
                i = end_idx + 1
                continue

        # 2. `raise unittest.SkipTest[(...)]` / `raise SkipTest[(...)]`
        if toks[i].kind == "IDENT" and toks[i].raw == "raise" and i + 1 < n and toks[i + 1].kind == "IDENT":
            chain_t, j = _read_dotted_ident(toks, i + 1)
            if (len(chain_t) >= 1 and chain_t[-1] == "SkipTest") or (len(chain_t) == 1 and chain_t[0] in imported_skiptest):
                end_idx = j - 1
                arg_toks = []
                if j < n and toks[j].raw == "(":
                    close_p = match_delim(toks, j)
                    arg_toks = toks[j + 1 : close_p]
                    end_idx = close_p
                span_toks = toks[i : end_idx + 1]
                exempt = _has_reproducer_in_str_tokens(arg_toks)
                hits.append(_SkipHit("Python unittest.SkipTest", _token_lines(span_toks, use_end_line=True), _snippet_from_tokens(span_toks), exempt))
                i = end_idx + 1
                continue

        # 3. Direct call or value expression (`pytest.skip(...)`, `self.skipTest(...)`, `pytestmark = pytest.mark.skip(...)`, `marks=pytest.mark.skip(...)`)
        if toks[i].kind == "IDENT" and (i == 0 or toks[i - 1].raw != "."):
            chain_t, j = _read_dotted_ident(toks, i)
            has_call = j < n and toks[j].raw == "("
            is_mark_or_ut_skip = _is_skip_chain(chain_t)
            is_direct_skip_call = has_call and (
                chain_t in (("pytest", "skip"), ("pytest", "xfail"))
                or (len(chain_t) == 1 and chain_t[0] in imported_skip_calls)
                or (len(chain_t) >= 2 and chain_t[-1] == "skipTest")
                or (len(chain_t) >= 2 and chain_t[-1] == "SkipTest")
                or (len(chain_t) == 1 and chain_t[0] in imported_skiptest)
            )
            if is_mark_or_ut_skip or is_direct_skip_call:
                end_idx = j - 1
                arg_toks = []
                if has_call:
                    close_p = match_delim(toks, j)
                    arg_toks = toks[j + 1 : close_p]
                    end_idx = close_p
                span_toks = toks[i : end_idx + 1]
                label = "Python pytest.skip()" if is_direct_skip_call else "Python pytest/unittest skip"
                if chain_t == ("pytest", "xfail"):
                    label = "Python pytest.xfail()"
                exempt = _has_reproducer_in_str_tokens(arg_toks)
                hits.append(_SkipHit(label, _token_lines(span_toks, use_end_line=True), _snippet_from_tokens(span_toks), exempt))
                i = end_idx + 1
                continue

        i += 1
    return hits


def _rust_attr_ignore_args(inner: list[RustToken]) -> list[RustToken] | None:
    """Returns argument tokens if a Rust attribute body is `ignore` or `cfg_attr(..., ignore...)`."""
    if not inner or inner[0].kind != "IDENT":
        return None
    if inner[0].raw == "ignore":
        return inner[1:]
    if inner[0].raw == "cfg_attr" and len(inner) >= 3 and inner[1].raw == "(":
        cp = _match_rust_delim(inner, 1)
        parts = _split_top_level_commas(inner[2:cp])
        for attr in parts[1:]:
            res = _rust_attr_ignore_args(attr)
            if res is not None:
                return res
    return None


def _scan_rust_skips(src: str) -> list[_SkipHit]:
    code = [t for t in lex_rust(src) if t.kind != "COMMENT"]
    hits: list[_SkipHit] = []
    n = len(code)
    i = 0
    while i < n:
        if code[i].raw == "#" and i + 1 < n and code[i + 1].raw == "[":
            cb = _match_rust_delim(code, i + 1)
            inner = code[i + 2 : cb]
            ignore_args = _rust_attr_ignore_args(inner)
            if ignore_args is not None:
                span_toks = code[i : cb + 1]
                exempt = _has_reproducer_in_str_tokens(ignore_args)
                hits.append(_SkipHit("Rust #[ignore]", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
            i = cb + 1
            continue
        i += 1
    return hits


def _jsts_header_toks(toks: list[Tok]) -> list[Tok]:
    """Extracts JS/TS call header and argument tokens outside callback `{ ... }` bodies."""
    out: list[Tok] = []
    brace_depth = 0
    for tok in toks:
        if tok.raw == "{":
            brace_depth += 1
            continue
        if tok.raw == "}":
            brace_depth = max(0, brace_depth - 1)
            continue
        if brace_depth == 0:
            out.append(tok)
    return out


def _scan_jsts_skips(src: str, *, jsx: bool = False, typescript: bool = False) -> list[_SkipHit]:
    expressions: list[list[Tok]] = []
    code = [
        t
        for t in lex_cfamily(
            src, template_strings=True, single_quote_string=True, js_regex_literals=True, jsx=jsx,
            typescript=typescript, template_expressions=expressions,
        )
        if t.kind != "COMMENT"
    ]
    hits = _jsts_skip_tokens(code)
    for expression in expressions:
        hits.extend(_jsts_skip_tokens(expression))
    return hits


def _jsts_skip_tokens(code: list[Tok]) -> list[_SkipHit]:
    hits: list[_SkipHit] = []
    skip_verbs = frozenset({"skip", "skipIf", "todo", "only"})
    n = len(code)
    i = 0
    while i < n:
        prev_raw = code[i - 1].raw if i > 0 else ""

        # Mocha `this.skip(...)`
        if (
            code[i].kind == "IDENT"
            and code[i].raw == "this"
            and prev_raw not in (".", "?.")
            and i + 3 < n
            and code[i + 1].raw == "."
            and code[i + 2].kind == "IDENT"
            and code[i + 2].raw == "skip"
            and code[i + 3].raw == "("
        ):
            close_p = match_delim(code, i + 3)
            span_toks = code[i : close_p + 1]
            exempt = _has_reproducer_in_str_tokens(code[i + 4 : close_p], stop_at_brace=True)
            hits.append(_SkipHit("JS/TS this.skip()", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
            i = close_p + 1
            continue

        # Structural member/call chain on `test` / `it` / `describe`:
        # e.g. `it.skip(...)`, `it.skip.each([...])(...)`, `describe.skip.each(...)`,
        # `test.concurrent.skip(...)`, `it.skipIf(cond)(...)`, `test.todo(...)`, `it.only(...)`
        if code[i].kind == "IDENT" and code[i].raw in ("test", "it", "describe") and prev_raw not in (".", "?."):
            j = i + 1
            members: list[str] = []
            calls: list[tuple[int, int]] = []
            while j < n:
                if code[j].raw in (".", "?.") and j + 1 < n and code[j + 1].kind == "IDENT":
                    members.append(code[j + 1].raw)
                    j += 2
                    continue
                if code[j].raw == "(":
                    cp = match_delim(code, j)
                    calls.append((j, cp))
                    j = cp + 1
                    if j < n and code[j].raw in (".", "?.", "("):
                        continue
                    break
                break
            if any(m in skip_verbs for m in members) and (calls or "todo" in members):
                chain_end = j - 1
                span_toks = _jsts_header_toks(code[i : chain_end + 1])
                all_args = [t for lo, hi in calls for t in code[lo + 1 : hi]]
                is_only = "only" in members
                exempt = (not is_only) and _has_reproducer_in_str_tokens(all_args, stop_at_brace=True)
                hits.append(
                    _SkipHit(
                        "JS/TS test.skip/.only/xit", _token_lines(span_toks), _snippet_from_tokens(span_toks),
                        exempt, supports_reproducer=not is_only,
                    )
                )
                first_brace = next((k for k in range(i, chain_end + 1) if code[k].raw == "{"), -1)
                i = first_brace + 1 if first_brace != -1 else chain_end + 1
                continue

        # `xit(...)`, `xtest(...)`, `xdescribe(...)`, `fit(...)`, `fdescribe(...)`
        if (
            code[i].kind == "IDENT"
            and code[i].raw in ("xit", "xtest", "xdescribe", "fit", "fdescribe")
            and prev_raw not in (".", "?.")
            and i + 1 < n
            and code[i + 1].raw == "("
        ):
            close_p = match_delim(code, i + 1)
            span_toks = _jsts_header_toks(code[i : close_p + 1])
            is_skip = code[i].raw.startswith("x")
            exempt = is_skip and _has_reproducer_in_str_tokens(code[i + 2 : close_p], stop_at_brace=True)
            hits.append(
                _SkipHit(
                    "JS/TS test.skip/.only/xit", _token_lines(span_toks), _snippet_from_tokens(span_toks),
                    exempt, supports_reproducer=is_skip,
                )
            )
            first_brace = next((k for k in range(i + 2, close_p) if code[k].raw == "{"), -1)
            i = first_brace + 1 if first_brace != -1 else close_p + 1
            continue
        i += 1
    return hits


def _scan_csharp_skips(src: str) -> list[_SkipHit]:
    code = [t for t in lex_cfamily(src, csharp_strings=True, preproc_lines=True) if t.kind not in ("COMMENT", "PREPROC")]
    hits: list[_SkipHit] = []
    skip_param_attrs = {"Fact", "Theory", "InlineData", "MemberData", "ClassData"}
    n = len(code)
    i = 0
    while i < n:
        if code[i].raw == "[":
            cb = match_delim(code, i)
            inner = code[attribute_name_start(code, i + 1, cb) : cb]
            for attr in _split_top_level_commas(inner):
                name, arg_pos = _qualified_name(attr, 0)
                if not name:
                    continue
                head = name.rsplit(".", 1)[-1].removesuffix("Attribute")
                if head in ("Ignore", "Explicit"):
                    arg_toks: list[Tok] = []
                    if arg_pos < len(attr) and attr[arg_pos].raw == "(":
                        cp = match_delim(attr, arg_pos)
                        arg_toks = attr[arg_pos + 1 : cp]
                    span_toks = [code[i], *attr, code[cb]]
                    exempt = _has_reproducer_in_str_tokens(arg_toks)
                    hits.append(
                        _SkipHit(
                            "C# [Ignore] / [Explicit] / [Fact(Skip=...)]",
                            _token_lines(span_toks),
                            _snippet_from_tokens(attr),
                            exempt,
                        )
                    )
                elif head in skip_param_attrs and arg_pos < len(attr) and attr[arg_pos].raw == "(":
                    cp = match_delim(attr, arg_pos)
                    arg_toks = attr[arg_pos + 1 : cp]
                    has_skip = any(
                        arg_toks[k].kind == "IDENT"
                        and arg_toks[k].raw == "Skip"
                        and k + 1 < len(arg_toks)
                        and arg_toks[k + 1].raw == "="
                        for k in range(len(arg_toks))
                    )
                    if has_skip:
                        span_toks = [code[i], *attr, code[cb]]
                        exempt = _has_reproducer_in_str_tokens(arg_toks)
                        hits.append(
                            _SkipHit(
                                "C# [Ignore] / [Explicit] / [Fact(Skip=...)]",
                                _token_lines(span_toks),
                                _snippet_from_tokens(attr),
                                exempt,
                            )
                        )
            i = cb + 1
            continue

        # `Assert.Ignore(...)` / `Assert.Inconclusive(...)`
        if code[i].kind == "IDENT" and (i == 0 or code[i - 1].raw != "."):
            chain, j = _read_dotted_ident(code, i)
            if len(chain) >= 2 and chain[-2] == "Assert" and chain[-1] in ("Ignore", "Inconclusive") and j < n and code[j].raw == "(":
                cp = match_delim(code, j)
                span_toks = code[i : cp + 1]
                arg_toks = code[j + 1 : cp]
                exempt = _has_reproducer_in_str_tokens(arg_toks)
                hits.append(_SkipHit("C# Assert.Ignore/Inconclusive", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
                i = cp + 1
                continue
        i += 1
    return hits


def _scan_cpp_skips(src: str) -> list[_SkipHit]:
    code = [t for t in lex_cfamily(src, cpp_raw_strings=True, preproc_lines=True) if t.kind not in ("COMMENT", "PREPROC")]
    hits: list[_SkipHit] = []
    gtest_macros = frozenset({"TEST", "TEST_F", "TEST_P", "TYPED_TEST", "TYPED_TEST_P"})
    n = len(code)
    i = 0
    while i < n:
        if code[i].kind == "IDENT" and code[i].raw == "GTEST_SKIP" and i + 1 < n and code[i + 1].raw == "(":
            cp = match_delim(code, i + 1)
            end = cp + 1
            if end < n and code[end].raw == "<<":
                while end < n and code[end].raw not in (";", "}", ")", "]"):
                    if code[end].raw in ("(", "{", "["):
                        end = match_delim(code, end)
                    end += 1
                if end < n and code[end].raw == ";":
                    end += 1
            span_toks = code[i:end]
            exempt = _has_reproducer_in_str_tokens(span_toks)
            hits.append(_SkipHit("C/C++ DISABLED_ / GTEST_SKIP", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
            i = cp + 1
            continue
        if code[i].kind == "IDENT" and code[i].raw in gtest_macros and i + 1 < n and code[i + 1].raw == "(":
            cp = match_delim(code, i + 1)
            arg_parts = _split_top_level_commas(code[i + 2 : cp])
            has_disabled = any(
                part and part[0].kind == "IDENT" and part[0].raw.startswith("DISABLED_")
                for part in arg_parts[:2]
            )
            if has_disabled:
                span_toks = code[i : cp + 1]
                hits.append(
                    _SkipHit(
                        "C/C++ DISABLED_ / GTEST_SKIP", _token_lines(span_toks), _snippet_from_tokens(span_toks),
                        exempt=False, supports_reproducer=False,
                    )
                )
            i = cp + 1
            continue
        i += 1
    return hits


def _scan_swift_kotlin_skips(src: str, *, is_swift: bool) -> list[_SkipHit]:
    toks = lex_cfamily(src, nested_block_comments=True, swift_strings=is_swift, kotlin_strings=not is_swift)
    code = [t for t in toks if t.kind != "COMMENT"]
    hits: list[_SkipHit] = []
    n = len(code)
    i = 0
    while i < n:
        if code[i].raw == "@" and i + 1 < n and code[i + 1].kind == "IDENT":
            chain, j = _read_dotted_ident(code, i + 1)
            head = chain[-1] if chain else ""
            if head in ("Ignore", "Disabled"):
                end_idx = j - 1
                arg_toks: list[Tok] = []
                if j < n and code[j].raw == "(":
                    cp = match_delim(code, j)
                    arg_toks = code[j + 1 : cp]
                    end_idx = cp
                span_toks = code[i : end_idx + 1]
                exempt = _has_reproducer_in_str_tokens(arg_toks)
                hits.append(_SkipHit("Swift/Kotlin test skip", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
                i = end_idx + 1
                continue
            if is_swift and head in ("Test", "Suite") and j < n and code[j].raw == "(":
                cp = match_delim(code, j)
                arg_toks = code[j + 1 : cp]
                for k in range(len(arg_toks) - 1):
                    if arg_toks[k].raw == "." and arg_toks[k + 1].kind == "IDENT" and arg_toks[k + 1].raw == "disabled":
                        dis_args: list[Tok] = []
                        if k + 2 < len(arg_toks) and arg_toks[k + 2].raw == "(":
                            d_cp = match_delim(arg_toks, k + 2)
                            dis_args = arg_toks[k + 3 : d_cp]
                        span_toks = code[i : cp + 1]
                        exempt = _has_reproducer_in_str_tokens(dis_args)
                        hits.append(_SkipHit("Swift @Test(.disabled)", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
                        break
                i = cp + 1
                continue
        if (
            is_swift
            and code[i].kind == "IDENT"
            and code[i].raw in ("XCTSkip", "XCTSkipIf", "XCTSkipUnless")
            and i + 1 < n
            and code[i + 1].raw == "("
        ):
            cp = match_delim(code, i + 1)
            span_toks = code[i : cp + 1]
            arg_toks = code[i + 2 : cp]
            exempt = _has_reproducer_in_str_tokens(arg_toks)
            hits.append(_SkipHit("Swift/Kotlin test skip", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
            i = cp + 1
            continue
        i += 1
    return hits


def _lex_file_skips(ext: str, src: str) -> list[_SkipHit]:
    if ext in PYTHON_EXTS:
        return _scan_python_skips(src)
    if ext == ".rs":
        return _scan_rust_skips(src)
    if ext in JSTS_EXTS:
        return _scan_jsts_skips(src, jsx=ext in JSX_EXTS, typescript=ext in TYPESCRIPT_EXTS)
    if ext in CSHARP_EXTS:
        return _scan_csharp_skips(src)
    if ext in CPP_EXTS:
        return _scan_cpp_skips(src)
    if ext in MOBILE_EXTS:
        return _scan_swift_kotlin_skips(src, is_swift=ext == ".swift")
    return []


def scan_diff_test_skips(
    added_lines_by_file: dict[str, list[tuple[int, str]]],
    *,
    head_sources: Mapping[str, str | bytes] | None = None,
) -> list[Finding]:
    """Checks changed files for bare CRs and lexes added lines for test skip directives."""
    findings: list[Finding] = []
    sources = head_sources or {}
    for rel in sorted(added_lines_by_file.keys() | sources.keys()):
        added_lines = added_lines_by_file.get(rel, [])
        src = sources.get(rel)
        if src is None:
            src = _synthesize_source(added_lines)
        ext = Path(rel).suffix.lower()
        lexed = ext in _LEXED_EXTS
        if isinstance(src, bytes):
            if not lexed and b"\r" not in src:
                continue
            try:
                src = src.decode("utf-8", errors="replace" if lexed else "strict")
            except UnicodeDecodeError:
                continue
        # Check every lexed extension. For other files, NUL and invalid UTF-8 indicate binary data.
        if (lexed or "\x00" not in src) and _BARE_CR_RE.search(src):
            findings.append(Finding(
                "HARD FAIL", "goodfence-bare-cr", rel, 1, rel, "LF or CRLF line endings", "bare carriage return",
                "replace carriage returns that are not followed by a line feed",
            ))
        if not added_lines:
            continue
        added_line_nums = {ln for ln, _ in added_lines}
        ordinals: dict[str, int] = {}
        for hit in _lex_file_skips(ext, src):
            if hit.exempt:
                continue
            overlap = added_line_nums if hit.lines is None else hit.lines & added_line_nums
            if not overlap:
                continue
            ord_idx = ordinals.get(hit.label, 0)
            ordinals[hit.label] = ord_idx + 1
            findings.append(
                Finding(
                    "HARD FAIL",
                    "goodfence-test-skip-added",
                    rel,
                    min(overlap),
                    hit.label,
                    "active test (or explicit `reproducer:` reason in the skip directive)"
                    if hit.supports_reproducer else "active test",
                    hit.snippet,
                    "cannot verify added lines for test skips" if hit.lines is None else "diff adds test skip/weakening directive",
                    anchor=f"{rel}\x00{hit.label}\x00{ord_idx}",
                )
            )
    return findings
