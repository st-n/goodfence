"""Parsers, GHA expression/shell helpers, command classification, and linter slices (rank 3)."""

from __future__ import annotations

from collections.abc import Mapping, Set as AbstractSet
from dataclasses import dataclass
import datetime
from hashlib import sha256
import json
import math
from pathlib import PurePosixPath
import re
import tomllib
from typing import Any

from goodfence.config import GoodfenceConfig
from goodfence.config_values import matches_any_glob
from goodfence.langs._pwsh_gate import BLOCK_KWS, BOOL_OPS, SCOPE_PREFIX_RE, SINGLE_PIPE
from goodfence.langs._pwsh_lex import MAX_DEPTH as PWSH_MAX_DEPTH, PwshLimit, Token as PwshToken, lex_pwsh
from goodfence.langs._script_common import (
    MODS, MULTI_SUB_TOOLS, RUN2, SUB, TOOLS, split_ascii_ws, stem_gate, strip_wrappers,
)
from goodfence.langs._shell_gate import _RUN2_OPT_ARGS, _TOOL_OPT_ARGS as _BASE_TOOL_OPTS, parse_python_cmd
from goodfence.model import Finding
from goodfence.script_config import (
    cmd_head as pwsh_cmd_head, cond_truth as pwsh_cond_truth, group_stmts as pwsh_group_stmts,
    split_if_branches as pwsh_split_if, split_tokens as pwsh_split_tokens,
    split_try_parts as pwsh_split_try, strip_leading_cast as pwsh_strip_cast,
)
from goodfence.yaml_subset import MAX_YAML_BYTES, YamlError, YamlNode, parse_yaml_subset

RULE_PARSE = "goodfence-parse-limit"
RULE_MIXED = "goodfence-policy-mixed"
MAX_GATE_CONFIG_BYTES = MAX_YAML_BYTES

_MAKEFILE_NAMES = frozenset({"Makefile", "makefile", "GNUmakefile", "justfile", "Justfile", ".justfile"})
_JUSTFILE_NAMES = frozenset({"justfile", "Justfile", ".justfile"})
_PYPROJECT_SLICE_TOOLS = ("ruff", "mypy", "pyright", "pytest", "coverage")
_TSCONFIG_NON_LINT_KEYS = frozenset({
    "paths", "baseUrl", "rootDir", "rootDirs", "outDir", "outFile",
    "declarationDir", "tsBuildInfoFile", "incremental", "composite",
})
_TSCONFIG_TOP_KEYS = ("extends", "files", "include", "exclude")
_ESLINT_JS_NAMES = frozenset({
    "eslint.config.js", "eslint.config.mjs", "eslint.config.cjs",
    "eslint.config.ts", "eslint.config.mts", "eslint.config.cts",
})
_MAKE_COND_DIRECTIVES = frozenset({"if", "ifdef", "ifndef", "ifeq", "ifneq", "else", "endif"})
_MAKE_OTHER_DIRECTIVES = frozenset({
    "include", "-include", "sinclude", "export", "unexport", "override", "define", "endef", "vpath",
})
_JUST_DIRECTIVES = frozenset({"alias", "export", "import", "mod", "set"})
_JUST_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_KNOWN_BASH_SHELLS = frozenset({"bash", "sh", "dash", "ash", "ksh", "zsh"})
_KNOWN_PWSH_SHELLS = frozenset({"pwsh", "powershell"})
_SAFE_BASH_SHORT_FLAGS = frozenset("euxvliabfhmpoETHBP")
_SAFE_BASH_LONG_FLAGS = frozenset({"--noprofile", "--norc", "--posix", "--login", "--restricted"})
_SAFE_PWSH_NOARG_FLAGS = frozenset({"-noprofile", "-nologo", "-noninteractive", "-nop", "-nol", "-noni"})
_SAFE_PWSH_ARG_FLAGS = frozenset({"-executionpolicy", "-ep", "-inputformat", "-outputformat"})
_YAML_INT_RE = re.compile(r"^-?[0-9]+$")
_JSON_TOK_RE = re.compile(r'"(?:\\.|[^"\\])*"|\{|\}|\n|:')
_GHA_TOK_RE = re.compile(r"\s+|'(?:''|[^'])*'|\"[^\"]*\"|\|\||&&|==|!=|[()!]|[A-Za-z0-9_~.+:/-]+")
_PY_INTERP_RE = re.compile(r"^python(?:[0-9]+(?:\.[0-9]+)*)?$")
_ASSIGN_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_TOOL_OPT_ARGS: dict[str, frozenset[str]] = {
    **_BASE_TOOL_OPTS,
    "cargo": _BASE_TOOL_OPTS["cargo"] | frozenset({"-p", "--package"}),
}
_PWSH_GATE_CMDS = frozenset({"invoke-pester", "invoke-scriptanalyzer", "pester"})
_PKG_GATE_SCRIPTS = frozenset({"test", "tests", "lint", "typecheck", "check", "checks", "ci", "verify"})
_DRY_RUN_FLAGS = frozenset({
    "--version", "--help", "-h", "-?", "--collect-only", "--co", "--no-run",
    "--list", "--list-tests", "--dry-run", "--just-print", "--recon",
    "--show-config", "--dump-config", "--summary",
})
_PASS_NO_TESTS_FLAGS = frozenset({
    "--passwithnotests", "--pass-with-no-tests",
    "--passwithnotests=true", "--pass-with-no-tests=true",
    "--passwithnotests=1", "--pass-with-no-tests=1",
})


def is_workflow_path(path: str) -> bool:
    if not path.startswith(".github/workflows/"):
        return False
    tail = path[len(".github/workflows/"):]
    return "/" not in tail and tail.lower().endswith((".yml", ".yaml"))


def is_package_json_path(path: str) -> bool:
    return PurePosixPath(path).name == "package.json"


def is_makefile_path(path: str) -> bool:
    return PurePosixPath(path).name in _MAKEFILE_NAMES


def is_justfile_path(path: str) -> bool:
    return PurePosixPath(path).name in _JUSTFILE_NAMES


def slice_kind(path: str) -> str | None:
    name = PurePosixPath(path).name
    if name in ("pyproject.toml", "Cargo.toml"):
        return "pyproject" if name[0] == "p" else "cargo"
    if name.startswith("tsconfig") and name.endswith(".json"):
        return "tsconfig"
    if name in ("clippy.toml", ".clippy.toml", "deny.toml"):
        return "toml_full"
    return "eslint" if (name.startswith(".eslintrc") or name in _ESLINT_JS_NAMES) else None


def is_gate_config_path(path: str) -> bool:
    return is_workflow_path(path) or is_package_json_path(path) or is_makefile_path(path) or slice_kind(path) is not None


def is_included_config(path: str, cfg: GoodfenceConfig) -> bool:
    return (
        not set(path.split("/")).intersection(cfg.exclude_dirs)
        and not matches_any_glob(path, cfg.generated_globs + cfg.vendor_globs)
    )


def decode_utf8_bounded(raw: bytes, label: str) -> tuple[str | None, str | None]:
    if len(raw) > MAX_GATE_CONFIG_BYTES:
        return None, f"{label}-size-limit"
    if b"\x00" in raw:
        return None, f"{label}-encoding"
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, f"{label}-encoding"
    normalized = text.replace("\r\n", "\n")
    if "\r" in normalized:
        return None, f"{label}-encoding"
    return normalized, None


# --- Command normalization, classification, and required matching ---

def is_dry_run_or_meta(raw_words: list[str], norm: list[str]) -> bool:
    head = norm[0].replace("\\", "/").rsplit("/", 1)[-1].lower() if norm else ""
    for args in (raw_words[1:], norm[1:]):
        for tok in args:
            if tok == "--":
                break
            if tok.lower() in _DRY_RUN_FLAGS or tok == "-V":
                return True
            if head in ("make", "gmake", "just") and (tok == "-n" or (head == "just" and tok == "-l")):
                return True
    return False


def _skip_tool_opts(args: list[str], opt_args: frozenset[str]) -> list[str]:
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            return args[i + 1 :]
        if not a.startswith("-") or a == "-":
            return args[i:]
        i += 2 if ("=" not in a and a in opt_args and i + 1 < n) else 1
    return []


def unwrap_command(words: list[str]) -> list[str]:
    i = 0
    while i < len(words) and _ASSIGN_PREFIX_RE.match(words[i]):
        i += 1
    rem_pairs, _ = strip_wrappers([(w, False) for w in words[i:]])
    cur = [w for w, _ in rem_pairs]
    for _ in range(8):
        if not cur:
            return []
        base = cur[0].replace("\\", "/").rsplit("/", 1)[-1]
        if len(cur) >= 2 and (base, cur[1]) in RUN2:
            tail = _skip_tool_opts(cur[2:], _RUN2_OPT_ARGS)
            if base in ("npm", "pnpm", "yarn", "bun") and cur[1] == "run":
                return [base, "run", *tail]
            cur = tail
            continue
        if base in ("npx", "bunx", "uvx") and len(cur) >= 2:
            cur = _skip_tool_opts(cur[1:], _TOOL_OPT_ARGS.get(base, frozenset()))
            continue
        if _PY_INTERP_RE.match(base):
            kind, target, rest = parse_python_cmd([(w, False) for w in cur[1:]])
            if kind == "mod" and target:
                return [target.split(".", 1)[0], *(w for w, _ in rest)]
            if kind == "script" and target and stem_gate(target):
                return [target, *(w for w, _ in rest)]
        break
    return cur


def classify_gate_cmd(
    raw_words: list[str], extra_gates: tuple[tuple[str, ...], ...], *, is_pwsh: bool = False,
) -> tuple[str | None, list[str]]:
    norm = unwrap_command(raw_words)
    if not norm or is_dry_run_or_meta(raw_words, norm):
        return None, []
    head = norm[0].replace("\\", "/").rsplit("/", 1)[-1]
    for extra in extra_gates:
        if len(extra) == 1 and head == extra[0]:
            return extra[0], norm
        if len(extra) >= 2 and head == extra[0] and tuple(norm[1 : len(extra)]) == extra[1:]:
            return " ".join(extra), norm
    if is_pwsh and head.lower() in _PWSH_GATE_CMDS:
        return head.lower(), norm
    if head in TOOLS or head in MODS:
        return head, norm
    if head in SUB:
        allowed = SUB[head]
        rest = _skip_tool_opts(norm[1:], _TOOL_OPT_ARGS.get(head, frozenset()))
        if head in MULTI_SUB_TOOLS:
            for tok in rest:
                if not tok.startswith("-") and tok in allowed:
                    return f"{head} {tok}", norm
        elif rest and rest[0] in allowed:
            return f"{head} {rest[0]}", norm
    if head in ("npm", "pnpm", "yarn", "bun") and len(norm) >= 3 and norm[1] == "run":
        if norm[2] in _PKG_GATE_SCRIPTS or norm[2] in TOOLS:
            return f"{head} run {norm[2]}", norm
    if stem_gate(norm[0]):
        return head, norm
    return None, norm


def has_pass_with_no_tests(words: list[str], gate_id: str | None) -> bool:
    if gate_id is None:
        return False
    low_gate = gate_id.lower()
    if not any(t in low_gate for t in ("jest", "vitest", "test", "npm", "pnpm", "yarn", "bun")):
        return False
    return any(tok.lower() in _PASS_NO_TESTS_FLAGS for tok in words[1:])


def cmd_matches_required(norm: list[str], req_tokens: list[str], is_pwsh: bool) -> bool:
    req_norm = unwrap_command(req_tokens)
    if not norm or not req_norm:
        return False
    head = norm[0].replace("\\", "/").rsplit("/", 1)[-1]
    req_head = req_norm[0].replace("\\", "/").rsplit("/", 1)[-1]
    if is_pwsh or req_head.lower() in _PWSH_GATE_CMDS:
        if head.lower() != req_head.lower():
            return False
    elif head != req_head:
        return False
    if len(req_norm) == 1:
        return True
    wanted = req_norm[1:]
    split_at = next((idx for idx, w in enumerate(wanted) if w.startswith("-")), len(wanted))
    sub_wanted, flag_wanted = wanted[:split_at], wanted[split_at:]
    if sub_wanted:
        rest = _skip_tool_opts(norm[1:], _TOOL_OPT_ARGS.get(head, frozenset()))
        sub_ok = rest[: len(sub_wanted)] == sub_wanted or (
            head in MULTI_SUB_TOOLS and all(any(not r.startswith("-") and r == w for r in rest) for w in sub_wanted)
        )
        if not sub_ok:
            return False
    return all(f in norm[1:] for f in flag_wanted)


# --- GHA expression & shell-template helpers (parity with workflow.rs) ---

def find_gha_expr_end(text: str, start: int) -> int:
    """Find closing `}}` of `${{ ... }}`, respecting GHA single-quoted literals."""
    i, n, in_sq = start, len(text), False
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
            i += 1
        elif ch == "'":
            in_sq, i = True, i + 1
        elif ch == "}" and i + 1 < n and text[i + 1] == "}":
            return i
        else:
            i += 1
    return -1


def strip_gha_braces(raw: str) -> str | None:
    s = raw.strip()
    if s.startswith("${{") and (end := find_gha_expr_end(s, 3)) >= 0 and end + 2 == len(s):
        return s[3:end]
    return None


_GHA_UNK = object()


def _gha_truthy(val: Any) -> bool | None:
    if val is _GHA_UNK:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0.0 and not math.isnan(val)
    return False if val is None else (bool(val) if isinstance(val, str) else None)


def _gha_atom_val(tok: str) -> Any:
    if tok[0] in ("'", '"'):
        return tok[1:-1].replace("''", "'") if tok[0] == "'" else tok[1:-1]
    low = tok.lower()
    if low in ("true", "false", "null", "~"):
        return True if low == "true" else (False if low == "false" else None)
    try:
        return float(int(low[2:], 16)) if low.startswith("0x") else float(tok)
    except ValueError:
        return _GHA_UNK


def eval_gha_const_bool(expr: str) -> bool | None:
    """Evaluate constant GitHub Actions boolean expressions (returning None if dynamic)."""
    s = expr.strip()
    if not s:
        return False
    toks, pos = [], 0
    for m in _GHA_TOK_RE.finditer(s):
        if m.start() != pos:
            return None
        pos = m.end()
        if not m.group(0).isspace():
            toks.append(m.group(0))
    if pos != len(s):
        return None
    n, idx = len(toks), [0]

    def peek() -> str | None:
        return toks[idx[0]] if idx[0] < n else None

    def parse_or(d: int) -> Any:
        lhs = parse_and(d)
        while peek() == "||":
            idx[0] += 1
            lt, rt = _gha_truthy(lhs), _gha_truthy(parse_and(d))
            lhs = True if (lt is True or rt is True) else (False if lt is False and rt is False else _GHA_UNK)
        return lhs

    def parse_and(d: int) -> Any:
        lhs = parse_cmp(d)
        while peek() == "&&":
            idx[0] += 1
            lt, rt = _gha_truthy(lhs), _gha_truthy(parse_cmp(d))
            lhs = False if (lt is False or rt is False) else (True if lt is True and rt is True else _GHA_UNK)
        return lhs

    def parse_cmp(d: int) -> Any:
        lhs = parse_unary(d)
        if (op := peek()) not in ("==", "!="):
            return lhs
        idx[0] += 1
        rhs = parse_unary(d)
        if lhs is _GHA_UNK or rhs is _GHA_UNK or type(lhs) is not type(rhs):
            return _GHA_UNK
        eq = (lhs.lower() == rhs.lower()) if isinstance(lhs, str) else (lhs == rhs)
        return eq if op == "==" else (not eq)

    def parse_unary(d: int) -> Any:
        if d > 32 or idx[0] >= n:
            return _GHA_UNK
        tok = toks[idx[0]]
        idx[0] += 1
        if tok == "!":
            t = _gha_truthy(parse_unary(d + 1))
            return _GHA_UNK if t is None else (not t)
        if tok == "(":
            v = parse_or(d + 1)
            if peek() != ")":
                return _GHA_UNK
            idx[0] += 1
            return v
        if peek() == "(":
            p = 0
            while idx[0] < n:
                p += int(toks[idx[0]] == "(") - int(toks[idx[0]] == ")")
                idx[0] += 1
                if p == 0:
                    break
            return _GHA_UNK
        return _gha_atom_val(tok)

    val = parse_or(0)
    return _gha_truthy(val) if idx[0] == n else None


def _validate_bash_template(args: list[str]) -> bool:
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "{0}":
            return i + 1 == n
        if a == "--":
            return i + 2 == n and args[i + 1] == "{0}"
        if a in _SAFE_BASH_LONG_FLAGS:
            i += 1
        elif len(a) >= 2 and a[0] in ("-", "+") and not a.startswith("--") and all(c in _SAFE_BASH_SHORT_FLAGS for c in a[1:]):
            if a.endswith("o"):
                if i + 1 >= n or args[i + 1].lower() == "noexec" or args[i + 1] == "{0}":
                    return False
                i += 2
            else:
                i += 1
        else:
            return False
    return False


def _validate_pwsh_template(args: list[str]) -> bool:
    i, n = 0, len(args)
    while i < n:
        a, low = args[i], args[i].lower()
        if a == "{0}":
            return i + 1 == n
        if low in _SAFE_PWSH_NOARG_FLAGS:
            i += 1
        elif low in _SAFE_PWSH_ARG_FLAGS:
            if i + 1 >= n or args[i + 1] == "{0}":
                return False
            i += 2
        elif low in ("-file", "-f"):
            return i + 2 == n and args[i + 1] == "{0}"
        elif low in ("-command", "-c"):
            return " ".join(args[i + 1 :]).strip().strip('"') in ("{0}", ". '{0}'", "& '{0}'", ". {0}", "& {0}")
        else:
            return False
    return False


def resolve_workflow_shell(raw_shell: str | None, runner: str) -> str | None:
    """Resolve workflow shell to `'shell'`, `'pwsh'`, `'both'`, or `None` (fail closed)."""
    if raw_shell is None:
        return "pwsh" if runner == "win" else ("both" if runner == "dynamic" else "shell")
    s = raw_shell.strip()
    if not s or "${{" in s:
        return None
    low = s.lower()
    if low in _KNOWN_BASH_SHELLS:
        return "shell"
    if low in _KNOWN_PWSH_SHELLS:
        return "pwsh"
    toks = split_ascii_ws(s)
    rem, _ = strip_wrappers([(t, False) for t in toks]) if toks else ([], False)
    if not rem:
        return None
    base = rem[0][0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    args = [t for t, _ in rem[1:]]
    if base in _KNOWN_BASH_SHELLS and _validate_bash_template(args):
        return "shell"
    if base in _KNOWN_PWSH_SHELLS and _validate_pwsh_template(args):
        return "pwsh"
    return None


def extract_pwsh_exec_commands(text: str) -> list[tuple[int, list[str], bool]]:
    """Extract statically reachable executable commands `(line, words, unconditional)` from PowerShell."""
    try:
        tokens = lex_pwsh(text).tokens
    except PwshLimit:
        return []
    fns: dict[str, list[PwshToken]] = {
        SCOPE_PREFIX_RE.sub("", z[1].v.lower()): body.kids or []
        for z in pwsh_group_stmts(tokens)
        if len(z) > 1 and z[0].k == "kw" and z[0].v in ("function", "filter", "workflow")
        and (body := next((t for t in z if t.k == "grp" and t.op == "{"), None)) is not None
    }
    out: list[tuple[int, list[str], bool]] = []
    call_stack: set[str] = set()

    def walk(seq: list[PwshToken], uncond: bool, depth: int) -> None:
        if depth > PWSH_MAX_DEPTH:
            return
        for orig_z in pwsh_group_stmts(seq):
            z, _ = pwsh_strip_cast(orig_z)
            if not z:
                continue
            if len(z) == 1 and z[0].k == "grp" and z[0].op in ("(", "$(", "@("):
                walk(z[0].kids or [], uncond, depth + 1)
                continue
            kw = z[0].v if z[0].k == "kw" else ""
            if kw in ("function", "filter", "workflow", "trap", "param"):
                continue
            if kw in BLOCK_KWS or kw in ("switch", "foreach", "for", "while", "until", "do"):
                br_u = uncond if (kw in BLOCK_KWS or kw == "do") else False
                for tok in z:
                    if tok.k == "grp" and tok.op == "{":
                        walk(tok.kids or [], br_u, depth + 1)
                continue
            if kw == "if":
                always, all_false = False, True
                for cond, body in pwsh_split_if(z):
                    if always:
                        break
                    truth = "unknown" if cond is None else pwsh_cond_truth(cond)
                    if truth != "false":
                        walk(body.kids or [], uncond and ((cond is None and all_false) or truth == "true"), depth + 1)
                        always |= truth == "true"
                        all_false &= cond is None
                continue
            if kw == "try":
                tb, handlers = pwsh_split_try(z)
                if tb is not None:
                    walk(tb.kids or [], uncond, depth + 1)
                for hk, blk in handlers:
                    walk(blk.kids or [], uncond if hk == "finally" else False, depth + 1)
                continue
            if kw in ("exit", "throw", "return"):
                return
            parts, seps = pwsh_split_tokens(z, BOOL_OPS)
            for pi, pp in enumerate(parts):
                p_uncond = uncond and (pi == 0 or seps[pi - 1] == "&&")
                for p in pwsh_split_tokens(pp, SINGLE_PIPE)[0]:
                    ht, args, inv = pwsh_cmd_head(p)
                    if ht is None:
                        continue
                    if ht.k == "grp" and ht.op == "{" and inv in ("&", "."):
                        walk(ht.kids or [], p_uncond, depth + 1)
                    elif ht.k not in ("var", "grp", "op"):
                        hs = ht.v.replace("\0", "$") if ht.dyn else ht.v
                        words = [hs] + [
                            f"-{a.v}" if a.k == "par" else (f"${a.v}" if a.k == "var" else (a.v.replace("\0", "$") if a.dyn else a.v))
                            for a in args if a.k in ("par", "word", "id", "str", "var")
                        ]
                        out.append((ht.line, words, p_uncond))
                        if (low := hs.lower()) in fns and low not in call_stack:
                            call_stack.add(low)
                            walk(fns[low], p_uncond, depth + 1)
                            call_stack.remove(low)

    walk(tokens, True, 0)
    return out


# --- package.json parser ---

def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token!r}")


def _has_surrogate(obj: Any) -> bool:
    if isinstance(obj, str):
        return any(0xD800 <= ord(c) <= 0xDFFF for c in obj)
    if isinstance(obj, list):
        return any(_has_surrogate(x) for x in obj)
    return isinstance(obj, dict) and any(_has_surrogate(k) or _has_surrogate(v) for k, v in obj.items())


def _loads_strict_json(text: str, *, object_pairs_hook: Any = None) -> tuple[Any, bool]:
    try:
        doc = json.loads(text, object_pairs_hook=object_pairs_hook, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError):
        return None, False
    return (None, False) if _has_surrogate(doc) else (doc, True)


def _find_json_script_lines(text: str) -> dict[str, int]:
    """Locate 1-based physical line numbers of keys inside root-level `"scripts": { ... }`."""
    found: dict[str, int] = {}
    line, depth, in_scripts, s_depth, expect_open = 1, 0, False, 0, False
    pending: tuple[str, int] | None = None
    for m in _JSON_TOK_RE.finditer(text):
        tok = m.group(0)
        if tok == "\n":
            line += 1
        elif tok == "{":
            depth += 1
            if expect_open:
                in_scripts, s_depth, expect_open = True, depth, False
            pending = None
        elif tok == "}":
            if in_scripts and depth == s_depth:
                break
            depth, pending, expect_open = depth - 1, None, False
        elif tok == ":":
            if pending is not None:
                key_s, sline = pending
                if not in_scripts and depth == 1 and key_s == "scripts":
                    expect_open = True
                elif in_scripts and depth == s_depth:
                    found.setdefault(key_s, sline)
                pending = None
        else:
            expect_open, sline = False, line
            line += tok.count("\n")
            try:
                pending = (json.loads(tok), sline)
            except json.JSONDecodeError:
                pending = None
    return found


def parse_pkg_scripts(raw: bytes) -> tuple[dict[str, tuple[int, str]] | None, str | None]:
    text, err = decode_utf8_bounded(raw, "package-json")
    if text is None:
        return None, err
    dup = [False]

    def hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                dup[0] = True
            out[k] = v
        return out

    doc, ok = _loads_strict_json(text, object_pairs_hook=hook)
    if not ok or not isinstance(doc, dict):
        return None, "package-json-malformed"
    if dup[0]:
        return None, "package-json-duplicate-key"
    if "scripts" not in doc:
        return {}, None
    scripts = doc["scripts"]
    if not isinstance(scripts, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in scripts.items()):
        return None, "package-json-malformed"
    line_map = _find_json_script_lines(text)
    return {k: (line_map.get(k, 1), v) for k, v in scripts.items()}, None


# --- Makefile / justfile parser ---

@dataclass(frozen=True, slots=True)
class MakeTarget:
    name: str
    line: int
    prereqs: tuple[str, ...]
    recipes: tuple[tuple[int, bool, str], ...]
    is_pwsh: bool = False


def _strip_recipe_prefixes(raw_cmd: str) -> tuple[bool, str]:
    s, ignore = raw_cmd.lstrip(" \t"), False
    while s and s[0] in ("@", "-", "+"):
        ignore |= s[0] == "-"
        s = s[1:].lstrip(" \t")
    return ignore, s


def _is_pwsh_shebang(line: str) -> bool:
    return line.startswith("#!") and any(
        tok.replace("\\", "/").rsplit("/", 1)[-1] in ("pwsh", "pwsh.exe", "powershell", "powershell.exe")
        for tok in split_ascii_ws(line[2:].lower())
    )


def parse_makefile(path: str, raw: bytes) -> tuple[dict[str, MakeTarget] | None, str | None]:
    text, err = decode_utf8_bounded(raw, "makefile")
    if text is None:
        return None, err
    is_just, lines = is_justfile_path(path), text.split("\n")
    targets: dict[str, MakeTarget] = {}
    cur_names: list[str] = []
    cur_line, cur_is_pwsh, just_default_pwsh, ignore_all = 1, False, False, False
    cur_prereqs: list[str] = []
    cur_recipes: list[tuple[int, bool, str]] = []
    ignored_targets: set[str] = set()

    def flush_reset(*, clear: bool = True) -> None:
        nonlocal cur_is_pwsh
        for tname in cur_names:
            prev = targets.get(tname)
            targets[tname] = (
                MakeTarget(tname, cur_line, tuple(cur_prereqs), tuple(cur_recipes), cur_is_pwsh)
                if prev is None
                else MakeTarget(tname, prev.line, prev.prereqs + tuple(cur_prereqs), prev.recipes + tuple(cur_recipes), prev.is_pwsh or cur_is_pwsh)
            )
        if clear:
            cur_names.clear()
            cur_prereqs.clear()
            cur_recipes.clear()
            cur_is_pwsh = False

    i, n = 0, len(lines)
    while i < n:
        ln, lno = lines[i], i + 1
        i += 1
        if not ln.strip(" \t"):
            continue
        if (ln.startswith((" ", "\t")) if is_just else ln.startswith("\t")) and cur_names:
            chunks = [ln.lstrip(" \t")]
            while chunks[-1].endswith("\\") and i < n:
                chunks[-1] = chunks[-1][:-1]
                chunks.append(lines[i].lstrip(" \t"))
                i += 1
            joined = " ".join(c for c in chunks if c)
            if is_just and not cur_recipes and joined.startswith("#!"):
                cur_is_pwsh |= _is_pwsh_shebang(joined)
            elif joined and not joined.startswith("#"):
                ign, cmd = _strip_recipe_prefixes(joined)
                if cmd:
                    cur_recipes.append((lno, ign, cmd))
            continue
        stripped = ln.strip(" \t")
        if stripped.startswith("#"):
            continue
        first_tok = next(iter(split_ascii_ws(stripped)), "").split("(", 1)[0]
        if not is_just and first_tok in _MAKE_COND_DIRECTIVES:
            continue
        if is_just and first_tok == "set" and "shell" in stripped.lower() and any(k in stripped.lower() for k in ("pwsh", "powershell")):
            just_default_pwsh = True
        if (is_just and first_tok in _JUST_DIRECTIVES) or (not is_just and first_tok in _MAKE_OTHER_DIRECTIVES):
            flush_reset()
            continue
        colon = stripped.find(":")
        if colon <= 0 or (colon + 1 < len(stripped) and stripped[colon + 1] == "="):
            if "=" in stripped:
                flush_reset()
            continue
        lhs = stripped[:colon].strip(" \t\r")
        if not is_just and lhs == ".IGNORE":
            flush_reset()
            ign_list = split_ascii_ws(stripped[colon + 1 :].split("#", 1)[0])
            ignore_all |= not ign_list
            ignored_targets.update(ign_list)
            continue
        flush_reset()
        if (not is_just and ("=" in lhs or lhs.startswith("."))) or (is_just and lhs.startswith("[")):
            continue
        rhs = stripped[colon + 1 :]
        if is_just:
            parts = split_ascii_ws(lhs.lstrip("@"))
            if parts and _JUST_NAME_RE.match(parts[0]):
                cur_prereqs = split_ascii_ws(rhs.split("#", 1)[0])
                cur_names, cur_is_pwsh, cur_line = [parts[0]], just_default_pwsh, lno
            continue
        if ";" in rhs:
            pre_part, inline_cmd = rhs.split(";", 1)
            ign, cmd = _strip_recipe_prefixes(inline_cmd)
            if cmd:
                cur_recipes.append((lno, ign, cmd))
        else:
            pre_part = rhs
        cur_prereqs = split_ascii_ws(pre_part.split("#", 1)[0])
        cur_names, cur_is_pwsh, cur_line = split_ascii_ws(lhs), False, lno
    flush_reset(clear=False)
    if ignore_all or ignored_targets:
        for tname, tgt in list(targets.items()):
            if ignore_all or tname in ignored_targets:
                targets[tname] = MakeTarget(tgt.name, tgt.line, tgt.prereqs, tuple((ln, True, cmd) for ln, _, cmd in tgt.recipes), tgt.is_pwsh)
    return targets, None


# --- Canonical Linter-Config Slices ---

_JSONC_COMMENT_RE = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/|/\*[\s\S]*$')
_JSONC_COMMA_RE = re.compile(r'"(?:\\.|[^"\\])*"|,(?=[ \t\n\r]*[}\]])')


def _strip_jsonc(text: str) -> tuple[str | None, str | None]:
    """Strip JSONC comments and trailing commas, failing closed on unterminated block comments."""
    unterminated = False

    def repl(m: re.Match[str]) -> str:
        nonlocal unterminated
        tok = m.group(0)
        if tok[0] == '"':
            return tok
        if tok.startswith("//"):
            return ""
        if not tok.endswith("*/"):
            unterminated = True
            return ""
        return "\n" * tok.count("\n")

    no_comments = _JSONC_COMMENT_RE.sub(repl, text)
    if unterminated:
        return None, "jsonc-unterminated-comment"
    return _JSONC_COMMA_RE.sub(lambda m: m.group(0) if m.group(0)[0] == '"' else "", no_comments), None


def _parse_jsonc_strict(text: str) -> tuple[Any, str | None]:
    cleaned, cerr = _strip_jsonc(text)
    if cleaned is None:
        return None, cerr
    doc, ok = _loads_strict_json(cleaned)
    return (doc, None) if ok else (None, "config-slice-malformed-json")


def _canon_json_value(val: Any) -> Any:
    if isinstance(val, dict):
        return {str(k): _canon_json_value(v) for k, v in sorted(val.items())}
    if isinstance(val, list):
        return [_canon_json_value(v) for v in val]
    if isinstance(val, bool) or val is None or isinstance(val, (int, str)):
        return val
    if isinstance(val, float):
        return "NaN" if math.isnan(val) else (("inf" if val > 0 else "-inf") if math.isinf(val) else val)
    if isinstance(val, (datetime.datetime, datetime.date, datetime.time)):
        return val.isoformat().replace("+00:00", "Z")
    return str(val)


def _hash_canonical_obj(obj: Any) -> str:
    payload = json.dumps(_canon_json_value(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return sha256(payload.encode("utf-8")).hexdigest()


def _parse_yaml_plain_scalar(value: str) -> Any:
    if value in ("true", "True", "TRUE"):
        return True
    if value in ("false", "False", "FALSE"):
        return False
    if _YAML_INT_RE.match(value) and -(1 << 63) <= (num := int(value)) <= (1 << 63) - 1:
        return num
    if ("." in value or "e" in value or "E" in value) and value.lstrip("-")[:1].isdigit():
        try:
            f = float(value)
            if math.isfinite(f):
                return f
        except ValueError:
            pass
    return value


def _yaml_to_json_obj(node: YamlNode) -> Any:
    if node.kind == "null":
        return None
    if node.kind == "scalar":
        return node.scalar if node.quoted else _parse_yaml_plain_scalar(node.scalar)
    if node.kind == "seq":
        return [_yaml_to_json_obj(it) for it in node.items]
    return {k: _yaml_to_json_obj(v) for k, _, v in node.entries}


def _is_empty_slice(obj: Any) -> bool:
    return obj is None or obj == {} or obj == [] or obj == ""


def canonical_linter_slice_hash(path: str, raw: bytes) -> tuple[str | None, str | None]:
    """Compute canonical SHA-256 of the linter-config slice for `path`."""
    kind = slice_kind(path)
    if kind is None:
        return None, None
    text, err = decode_utf8_bounded(raw, "config-slice")
    if text is None:
        return None, err
    if kind in ("pyproject", "cargo", "toml_full"):
        try:
            doc = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return None, "config-slice-malformed-toml"
        if kind == "pyproject":
            tool = doc.get("tool")
            if not isinstance(tool, dict):
                return None, None
            sl = {k: tool[k] for k in _PYPROJECT_SLICE_TOOLS if k in tool}
            return (_hash_canonical_obj(sl) if sl else None), None
        if kind == "cargo":
            sl: dict[str, Any] = {}
            if "lints" in doc:
                sl["lints"] = doc["lints"]
            if isinstance(ws := doc.get("workspace"), dict) and "lints" in ws:
                sl["workspace.lints"] = ws["lints"]
            return (_hash_canonical_obj(sl) if sl else None), None
        return (_hash_canonical_obj(doc) if doc else None), None
    if kind == "tsconfig":
        doc, jerr = _parse_jsonc_strict(text)
        if jerr is not None or not isinstance(doc, dict):
            return None, jerr or "config-slice-malformed-json"
        sl = {}
        if "compilerOptions" in doc:
            co = doc["compilerOptions"]
            if not isinstance(co, dict):
                return None, "config-slice-malformed-json"
            if filt := {k: v for k, v in co.items() if k not in _TSCONFIG_NON_LINT_KEYS}:
                sl["compilerOptions"] = filt
        for key in _TSCONFIG_TOP_KEYS:
            if key in doc:
                sl[key] = doc[key]
        return (_hash_canonical_obj(sl) if sl else None), None
    name = PurePosixPath(path).name.lower()
    if name.endswith((".yml", ".yaml")):
        try:
            obj = _yaml_to_json_obj(parse_yaml_subset(raw))
        except YamlError as exc:
            return None, exc.cause
        return (None if _is_empty_slice(obj) else _hash_canonical_obj(obj)), None
    if name.endswith(".json"):
        doc, jerr = _parse_jsonc_strict(text)
        return (None, jerr) if jerr is not None else (None if _is_empty_slice(doc) else _hash_canonical_obj(doc), None)
    if name == ".eslintrc":
        doc, jerr = _parse_jsonc_strict(text)
        if jerr is None:
            return (None if _is_empty_slice(doc) else _hash_canonical_obj(doc)), None
        try:
            obj = _yaml_to_json_obj(parse_yaml_subset(raw))
        except YamlError:
            return None, "config-slice-malformed-json"
        return (None if _is_empty_slice(obj) else _hash_canonical_obj(obj)), None
    norm = "\n".join(ln.strip() for ln in text.split("\n") if ln.strip())
    return (sha256(norm.encode("utf-8")).hexdigest() if norm else None), None


def evaluate_config_slices(
    base_files: Mapping[str, bytes],
    cand_files: Mapping[str, bytes],
    touched: AbstractSet[str],
    cfg: GoodfenceConfig,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    notices: list[str] = []
    slice_paths = sorted(p for p in touched if slice_kind(p) is not None and is_included_config(p, cfg))
    if not slice_paths:
        return findings, notices
    changed_slices: list[str] = []
    for path in slice_paths:
        b_raw, c_raw = base_files.get(path), cand_files.get(path)
        b_hash, b_err = canonical_linter_slice_hash(path, b_raw) if b_raw is not None else (None, None)
        if c_raw is None:
            c_hash = None
        else:
            c_hash, err = canonical_linter_slice_hash(path, c_raw)
            if err is not None:
                findings.append(Finding(
                    "HARD FAIL", RULE_PARSE, path, 1, err,
                    "valid linter configuration", err,
                    "linter configuration could not be parsed", anchor=f"ci-slice-parse\0{path}",
                ))
                continue
        if b_err is not None:
            findings.append(Finding(
                "HARD FAIL", RULE_PARSE, path, 1, f"baseline:{b_err}",
                "parseable baseline linter configuration", b_err,
                "baseline linter configuration could not be parsed; cannot verify slice preservation",
                anchor=f"ci-slice-base-parse\0{path}",
            ))
            continue
        if b_hash != c_hash:
            changed_slices.append(path)
    if not changed_slices:
        return findings, notices
    if other_touched := set(touched) - set(changed_slices):
        for path in changed_slices:
            findings.append(Finding(
                "HARD FAIL", RULE_MIXED, path, 1, "linter-config-slice",
                "separate PR for linter config changes",
                f"linter config slice changed with {len(other_touched)} other file(s)",
                "canonical linter config slice cannot be modified alongside non-config edits",
                anchor=f"ci-slice\0{path}",
            ))
    else:
        notices.extend(f"[OWNER REVIEW REQUIRED] linter config slice changed: {p}" for p in changed_slices)
    return findings, notices
