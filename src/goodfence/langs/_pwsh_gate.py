"""PowerShell gate-bypass predicates, function graph, and flow state (rank 2)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import heapq
import re

from goodfence.langs._pwsh_lex import MAX_DEPTH, Token
from goodfence.script_config import (
    PWSH_DASH, PWSH_PIPE_OPS as PIPE_OPS, ScriptConfig, cmd_head, cmd_name, cond_truth, eval_literal,
    exit_is_zero, extract_assign_chain, find_assign_eq, flat_tokens, group_stmts, is_qualified_cmd,
    parse_pwsh_number, parse_set_var, split_if_branches, split_pwsh_ws, split_tokens,
    strip_leading_cast, strip_pwsh_ws, token_lists, var_scope,
)

GATE_CMDLETS = frozenset({
    "invoke-pester", "invoke-scriptanalyzer", "invoke-formatter",
    "assert-build", "invoke-build", "invoke-psake",
})
TOOLS = frozenset({
    "pytest", "tox", "nox", "ctest", "goodfence", "ruff", "mypy", "pyright",
    "eslint", "tsc", "shellcheck", "clang-tidy", "jest", "vitest",
    "golangci-lint", "actionlint", "pre-commit", "semgrep",
})
SUB_GATES: dict[str, frozenset[str]] = {
    "cargo": frozenset({"test", "clippy", "check", "nextest", "deny", "audit", "fmt"}),
    "go": frozenset({"test", "vet"}),
    "npm": frozenset({"test", "audit"}),
    "pnpm": frozenset({"test", "lint"}),
    "yarn": frozenset({"test", "lint"}),
    "dotnet": frozenset({"test", "format"}),
    "make": frozenset({"test", "check", "lint"}),
    "git": frozenset(), "python": frozenset(), "python3": frozenset(), "py": frozenset(),
}
STEMS = frozenset({"test", "tests", "check", "checks", "gate", "gates", "verify", "lint", "ci", "selftest"})
LOG_CMDS = frozenset({
    "write-host", "write-warning", "write-verbose", "write-information", "write-debug",
    "out-host", "oh", "out-null", "out-default", "out-string", "out-file",
    "tee-object", "tee", "write-output", "echo", "write",
})
NOOP_CMDS = LOG_CMDS | frozenset({"true"})
SET_VAR_CMDS = frozenset({"set-variable", "sv", "set", "new-variable", "nv", "set-item", "si", "new-item", "ni", "clear-variable", "clv"})
INLINE_SB_CMDS = frozenset({"foreach-object", "%", "foreach", "where-object", "?", "where", "invoke-command", "icm", "measure-command"})
DEFERRED_SB_CMDS = frozenset({"start-job", "sajb", "start-threadjob", "register-objectevent", "register-engineevent", "register-wmievent", "new-module", "nmo"})
BOOL_OPS = frozenset({"||", "&&"})
SINGLE_PIPE = frozenset({"|"})
CTRL_KWS = frozenset({"try", "if", "switch", "foreach", "for", "while", "do", "until"})
BLOCK_KWS = frozenset({"begin", "process", "end", "clean", "dynamicparam"})
_EA_SILENT_NAMES = ("silentlycontinue", "ignore")
_CMP_OPS = frozenset({"eq", "ne", "gt", "lt", "ge", "le"})
_CMP_FLIP = {"gt": "lt", "lt": "gt", "ge": "le", "le": "ge"}
EXT_RE = re.compile(r"\.(exe|cmd|bat|ps1|sh|py)$")
SYS_BIN_TEST_RE = re.compile(r"(?:/usr)?(?:/local)?/s?bin/(?:test|check)$")
SCOPE_PREFIX_RE = re.compile(r"^(?:(?:global|script|local|private|variable):)+")
STEM_SPLIT_RE = re.compile(r"[-_.]")
_INF_STEP = 10**9


@dataclass(slots=True)
class _FnEffects:
    global_eap: str | None = None
    global_nat: bool | None = None
    script_eap: str | None = None
    script_nat: bool | None = None
    local_eap: str | None = None
    local_nat: bool | None = None
    global_lec: bool = False
    script_lec: bool = False
    local_lec: bool = False


def join_fn_effects(a: _FnEffects, b: _FnEffects) -> _FnEffects:
    def je(x, y): return x if x == y else (y if x is None else (x if y is None else ("silent" if "silent" in (x, y) else "unknown")))
    def jn(x, y): return x if x == y else (y if x is None else (x if y is None else (x and y)))
    return _FnEffects(je(a.global_eap, b.global_eap), jn(a.global_nat, b.global_nat), je(a.script_eap, b.script_eap), jn(a.script_nat, b.script_nat), je(a.local_eap, b.local_eap), jn(a.local_nat, b.local_nat), a.global_lec or b.global_lec, a.script_lec or b.script_lec, a.local_lec or b.local_lec)


@dataclass(slots=True)
class FuncDef:
    idx: int
    clean_lower: str
    display_name: str
    line: int
    end_line: int
    body: Token


def _has_gate_stem(text: str) -> bool:
    return bool(STEMS & set(STEM_SPLIT_RE.split(text.lower())))


def _is_ea(par_name: str) -> bool:
    return par_name == "ea" or (par_name.startswith("errora") and "erroraction".startswith(par_name))


def ea_silent_name(text: str) -> bool:
    v = strip_pwsh_ws(text).lower()
    return bool(v) and any(x.startswith(v) for x in _EA_SILENT_NAMES) and not "stop".startswith(v) and not "inquire".startswith(v)


def ea_str_class(text: str) -> str:
    v = strip_pwsh_ws(text).rsplit("::", 1)[-1]
    num = parse_pwsh_number(v)
    if num is not None:
        return "silent" if num in (0, 4) else "stop" if num == 1 else "default" if num in (2, 3, 5) else "unknown"
    vl = v.lower()
    return "silent" if ea_silent_name(vl) else "stop" if vl == "stop" else "default" if vl in ("continue", "inquire", "break") else "unknown"


def ea_value(toks) -> str:
    lk, lv = eval_literal(toks)
    if lk == "num":
        return "silent" if lv[0] in (0, 4) else "stop" if lv[0] == 1 else "default" if lv[0] in (2, 3, 5) else "unknown"
    if lk in ("str", "enum"):
        return ea_str_class(lv)
    if lk == "unk":
        for tok in flat_tokens(toks):
            if not tok.dyn and ((tok.k in ("str", "word") and ea_str_class(tok.v) == "silent") or (tok.k == "id" and (parse_pwsh_number(tok.v) in (0, 4) or ea_silent_name(tok.v)))):
                return "silent"
    return "unknown"


def parse_extra_gates(config: ScriptConfig) -> list[tuple[str, ...]]:
    return [p for raw in config.gate_commands if (p := tuple(tok.lower() for tok in split_pwsh_ws(raw)))]


def _match_extra_gate(head_tok: Token, n: str, base: str, words: list[str], extra_gates: list[tuple[str, ...]]) -> tuple[str, str] | None:
    full_norm = head_tok.v.replace("\\", "/").lower()
    for parts in extra_gates:
        head_pat = parts[0].replace("\\", "/")
        if not (n == head_pat or base == head_pat or ("/" in head_pat and full_norm == head_pat)):
            continue
        if len(parts) == 1:
            return ("script" if head_pat.endswith(".ps1") else "custom"), (base if "/" not in head_pat else head_pat)
        if words[: len(parts) - 1] == list(parts[1:]):
            return "native", " ".join(parts)
    return None


def classify_builtin_gate(head_tok: Token, args: list[Token], extra_gates: list[tuple[str, ...]]) -> tuple[str, str] | None:
    n = cmd_name(head_tok)
    base = EXT_RE.sub("", n)
    if n in GATE_CMDLETS:
        return "cmdlet", n
    words = [x.v.lower() for x in args if x.k in ("word", "str") and not x.v.startswith("-")]
    pars = [x.v for x in args if x.k == "par"]
    if base in TOOLS:
        if args and ((args[0].k == "par" and args[0].v == "version") or (args[0].k == "word" and args[0].v.lower() == "--version")):
            return None
        return None if (base == "goodfence" and words[:1] in (["init"], ["doctor"])) else ("native", base)
    if base in SUB_GATES:
        sub_words = words[1:] if (base == "cargo" and words and words[0].startswith("+")) else words
        if sub_words and sub_words[0] in SUB_GATES[base]:
            return "native", f"{base} {sub_words[0]}"
        if base.startswith("py") and "m" in pars and words and words[0] in TOOLS:
            return "native", words[0]
        if base.startswith("py") and words and _has_gate_stem(words[0].replace("\\", "/").split("/")[-1]):
            return "native", words[0]
        if base in ("npm", "pnpm", "yarn") and words[:1] == ["run"] and len(words) > 1 and _has_gate_stem(words[1]):
            return "native", f"{base} run {words[1]}"
        return _match_extra_gate(head_tok, n, base, sub_words, extra_gates)
    if (custom := _match_extra_gate(head_tok, n, base, words, extra_gates)) is not None:
        return custom
    if ("/" in head_tok.v or "\\" in head_tok.v or "\0/" in head_tok.v) and SYS_BIN_TEST_RE.search(head_tok.v) is None and _has_gate_stem(base) and not head_tok.v.endswith("\0"):
        return ("script" if n.endswith(".ps1") else "native"), base
    return None


def _live_branches(z: list[Token]):
    out = []
    for cond, body in split_if_branches(z):
        truth = "unknown" if cond is None else cond_truth(cond)
        if truth == "false":
            continue
        out.append((cond, body, truth))
        if truth == "true":
            break
    return out


def _is_noop(stmt: list[Token], depth: int = 0, in_loop: bool = False) -> bool:
    if depth > 16:
        return False
    part, _ = strip_leading_cast(stmt)
    if not part:
        return True
    if len(part) == 1 and part[0].k == "grp" and part[0].op in ("(", "$(", "@(", "@{"):
        return all(_is_noop(s, depth + 1, in_loop) for s in group_stmts(part[0].kids or []))
    kw = part[0].v if part[0].k == "kw" else ""
    if kw == "throw":
        return False
    if in_loop and kw in ("continue", "break"):
        return True
    if kw == "if":
        return all(all(_is_noop(s, depth + 1, in_loop) for s in group_stmts(b.kids or [])) for _, b, _ in _live_branches(part))
    if kw in ("foreach", "for", "while", "until", "do", "switch", "try"):
        sub = in_loop or kw != "try"
        return all(all(_is_noop(s, depth + 1, sub) for s in group_stmts(b.kids or [])) for b in part if b.k == "grp" and b.op == "{")
    if kw == "exit":
        return exit_is_zero(part[1:])
    if kw == "return":
        return len(part) == 1 or (not any(t.status for t in flat_tokens(part[1:])) and (eval_literal(part[1:])[0] != "unk" or (len(part) == 2 and part[1].k in ("var", "str"))))
    parts, _ = split_tokens(part, PIPE_OPS)
    if len(parts) > 1:
        return all(_is_noop(p, depth + 1, in_loop) for p in parts)
    head_tok, _, _ = cmd_head(part)
    if head_tok is not None and not head_tok.kids:
        return cmd_name(head_tok) in NOOP_CMDS
    if len(part) <= 2 and part[-1].k == "grp" and part[-1].op in ("$(", "(", "{", "@(", "@{"):
        return all(_is_noop(s, depth + 1, in_loop) for s in group_stmts(part[-1].kids or []))
    if any(t.k == "op" and t.v == "=" for t in part):
        return not any(t.k == "kw" and t.v == "throw" for t in part)
    return all(t.k in ("var", "str", "id") or (t.k == "op" and t.v in (".", "::")) for t in part)


def _lec_target(stmt: list[Token]) -> str:
    part, _ = strip_leading_cast(stmt)
    targets, rhs = extract_assign_chain(part)
    if targets and exit_is_zero(rhs):
        if lec_sc := [sc for sc, base in targets if base == "lastexitcode"]:
            return "global" if any(s in ("global", "script") for s in lec_sc) else "local"
    head_tok, args, _ = cmd_head(part)
    n = cmd_name(head_tok)
    if n in SET_VAR_CMDS and (parsed := parse_set_var(n, args)) is not None and parsed[0] == "lastexitcode" and exit_is_zero(parsed[2]):
        return "global" if parsed[1] in ("global", "script") else "local"
    return ""


def _resets_status(stmt: list[Token], depth: int = 0) -> bool:
    part, _ = strip_leading_cast(stmt)
    if not part:
        return False
    if target := _lec_target(part):
        return target == "global" or depth == 0
    if part[0].k == "kw" and part[0].v == "exit":
        return depth > 0 and exit_is_zero(part[1:])
    if len(part) == 1 and part[0].k == "grp" and part[0].op == "(" and depth < 8:
        ss = group_stmts(part[0].kids or [])
        return bool(ss) and any(_resets_status(s, depth) for s in ss)
    if len(part) <= 2 and part[-1].k == "grp" and part[-1].op in ("$(", "@(", "{") and depth < 8:
        ss = group_stmts(part[-1].kids or [])
        return bool(ss) and any(_resets_status(s, depth + 1) for s in ss)
    head_tok, args, _ = cmd_head(part)
    if head_tok is not None and not head_tok.kids:
        n = cmd_name(head_tok)
        if n == "true":
            return True
        if n in ("cmd", "cmd.exe"):
            w = [x.v.lower() for x in args]
            if len(w) >= 2 and w[-2] == "exit" and parse_pwsh_number(w[-1]) == 0:
                return True
            if w and len(sub := split_pwsh_ws(w[-1])) >= 2 and sub[-2] == "exit" and parse_pwsh_number(sub[-1]) == 0:
                return True
    return False


def _body_has_mask(seq: list[Token], allow_continue: bool, depth: int = 0) -> bool:
    if depth > MAX_DEPTH:
        return False
    for raw_z in group_stmts(seq):
        z, _ = strip_leading_cast(raw_z)
        if not z:
            continue
        if len(z) == 1 and z[0].k == "grp" and z[0].op in ("(", "$(", "@("):
            if _body_has_mask(z[0].kids or [], allow_continue, depth + 1):
                return True
            continue
        kw = z[0].v if z[0].k == "kw" else ""
        if kw in ("function", "filter", "workflow"):
            continue
        if kw in ("break", "throw"):
            break
        if (kw == "continue" and allow_continue) or (kw == "exit" and exit_is_zero(z[1:])):
            return True
        if kw == "if":
            if any(_body_has_mask(b.kids or [], allow_continue, depth + 1) for _, b, _ in _live_branches(z)):
                return True
            continue
        is_dot, is_loop = (z[0].k == "inv" and z[0].v == "."), kw in ("foreach", "for", "while", "until", "do")
        for tok in z:
            if tok.k == "grp" and tok.op in ("(", "$(", "@(", "{"):
                sub = False if is_loop else (allow_continue if (tok.op != "{" or is_dot or kw in ("switch", "try")) else False)
                if _body_has_mask(tok.kids or [], sub, depth + 1):
                    return True
    return False


def _body_always_aborts(seq: list[Token], depth: int = 0) -> bool:
    if depth > MAX_DEPTH:
        return False
    for raw_z in group_stmts(seq):
        z, _ = strip_leading_cast(raw_z)
        if not z:
            continue
        if len(z) == 1 and z[0].k == "grp" and z[0].op in ("(", "$(", "@("):
            if _body_always_aborts(z[0].kids or [], depth + 1):
                return True
            continue
        kw = z[0].v if z[0].k == "kw" else ""
        if kw in ("function", "filter", "workflow"):
            continue
        if kw == "continue":
            return False
        if kw in ("break", "throw"):
            return True
        if kw == "exit":
            return not exit_is_zero(z[1:])
        if kw == "if":
            live = _live_branches(z)
            if live and (any(c is None for c, _, _ in live) or live[-1][2] == "true") and all(_body_always_aborts(b.kids or [], depth + 1) for _, b, _ in live):
                return True
    return False


def _trap_masks(body_kids: list[Token]) -> bool:
    return _body_has_mask(body_kids, True) or not _body_always_aborts(body_kids)


def is_discard_stmt(raw_stmt: list[Token], depth: int = 0) -> bool:
    if depth > 16:
        return False
    stmt, is_void = strip_leading_cast(raw_stmt)
    if is_void or not stmt:
        return True
    if len(stmt) == 1 and stmt[0].k == "grp" and stmt[0].op in ("(", "$(", "@("):
        return all(is_discard_stmt(s, depth + 1) for s in group_stmts(stmt[0].kids or []))
    if len(stmt) >= 3 and stmt[0].k == "var" and stmt[1].k == "op" and stmt[1].v == "=":
        return var_scope(stmt[0].v)[1] == "null"
    parts, _ = split_tokens(stmt, PIPE_OPS)
    if not any(t.k == "kw" for t in stmt) and cmd_name(cmd_head(parts[-1])[0]) in LOG_CMDS:
        return True
    if any(t.k == "kw" or (t.k == "op" and t.v == "=") for t in stmt) or cmd_head(stmt)[0] is not None:
        return False
    return not any(stmt[i].k == "id" and stmt[i + 1].k == "grp" and stmt[i + 1].op == "(" for i in range(len(stmt) - 1))


def _cond_op_kind(toks: list[Token], err_vars: set[str], res_vars: set[str]) -> tuple[str, str]:
    ts, _ = strip_leading_cast([t for t in toks if t.k != "nl"])
    while len(ts) == 1 and ts[0].k == "grp" and ts[0].op in ("(", "$(", "@("):
        ts, _ = strip_leading_cast([t for t in (ts[0].kids or []) if t.k != "nl"])
    if not ts:
        return "other", ""
    if ts[0].k == "var":
        b = var_scope(ts[0].v)[1]
        if len(ts) == 1 and not ts[0].op:
            if b == "lastexitcode":
                return "lec", "status"
            if b == "?":
                return "ok", "status"
        if b in err_vars:
            return "err", f"err:{b}"
        if b in res_vars:
            props = "".join(t.v.lower() for t in ts[1:] if t.k in ("id", "word")) + ts[0].op.lower()
            return ("failcount" if ("fail" in props or "error" in props) else "passflag" if ("pass" in props or "success" in props) else "res"), f"res:{b}"
    lk, lv = eval_literal(ts)
    return (("zero" if lv[0] == 0 else "nonzero") if lk == "num" else ("true" if lv else "false") if lk == "bool" else "zero" if lk == "null" else "other"), ""


def classify_cond_branch(cond_tok: Token | None, err_vars: set[str], res_vars: set[str]) -> tuple[str, str]:
    if cond_tok is None or cond_tok.k != "grp" or cond_tok.op != "(":
        return "other", ""
    ts, neg = [t for t in (cond_tok.kids or []) if t.k != "nl"], False
    while ts:
        ts, _ = strip_leading_cast(ts)
        if len(ts) == 1 and ts[0].k == "grp" and ts[0].op in ("(", "$(", "@("):
            ts = [t for t in (ts[0].kids or []) if t.k != "nl"]
        elif ts[0].k == "op" and ts[0].v == "!":
            neg, ts = not neg, ts[1:]
        elif len(ts) >= 2 and ts[0].k == "op" and ts[0].v in PWSH_DASH and ts[1].k == "id" and ts[1].v.lower() == "not":
            neg, ts = not neg, ts[2:]
        elif ts[0].k == "par" and ts[0].v == "not":
            neg, ts = not neg, ts[1:]
        else:
            break
    if not ts:
        return "other", ""
    cmp_i, cmp_op, step = -1, "", 0
    for i, t in enumerate(ts):
        if t.k == "op" and t.v in PWSH_DASH and i + 1 < len(ts) and ts[i + 1].k == "id" and ts[i + 1].v.lower() in _CMP_OPS:
            cmp_i, cmp_op, step = i, ts[i + 1].v.lower(), 2
            break
        if t.k == "par" and t.v in _CMP_OPS:
            cmp_i, cmp_op, step = i, t.v, 1
            break
    if cmp_i >= 0:
        lk, ls = _cond_op_kind(ts[:cmp_i], err_vars, res_vars)
        rk, rs = _cond_op_kind(ts[cmp_i + step :], err_vars, res_vars)
        if lk in ("zero", "nonzero", "true", "false") and rk in ("lec", "ok", "err", "failcount", "passflag", "res"):
            lk, ls, rk, rs, cmp_op = rk, rs, lk, ls, _CMP_FLIP.get(cmp_op, cmp_op)
        src = ls
        if lk in ("lec", "err", "failcount"):
            cls = "failure" if (cmp_op in ("ne", "gt") and rk == "zero") else "success" if (cmp_op == "eq" and rk == "zero") else "specific" if (cmp_op == "eq" and rk == "nonzero") else "other"
        elif lk in ("ok", "passflag"):
            cls = "failure" if ((cmp_op == "eq" and rk == "false") or (cmp_op == "ne" and rk == "true")) else "success" if ((cmp_op == "eq" and rk == "true") or (cmp_op == "ne" and rk == "false")) else "other"
        else:
            cls = "other"
    else:
        lk, src = _cond_op_kind(ts, err_vars, res_vars)
        cls = "failure" if lk in ("lec", "err", "failcount") else "success" if lk in ("ok", "passflag") else "other"
    return (("success" if cls == "failure" else "failure") if (neg and cls in ("failure", "success")) else cls), src


@dataclass(slots=True)
class PwshScopeFrame:
    eap: str | None = None
    nat: bool | None = None
    saved: dict[str, str] = field(default_factory=dict)

    def copy(self) -> PwshScopeFrame:
        return PwshScopeFrame(self.eap, self.nat, dict(self.saved))


@dataclass(slots=True)
class PwshFlowState:
    frames: list[PwshScopeFrame]
    fn: str = ""
    cap: bool = False

    def copy(self) -> PwshFlowState: return PwshFlowState([f.copy() for f in self.frames], self.fn, self.cap)

    def eff_eap(self, up_to: int | None = None) -> str:
        return next((self.frames[i].eap for i in range(len(self.frames) - 1 if up_to is None else up_to, -1, -1) if self.frames[i].eap is not None), "default")

    def eff_nat(self, up_to: int | None = None) -> bool:
        return next((self.frames[i].nat for i in range(len(self.frames) - 1 if up_to is None else up_to, -1, -1) if self.frames[i].nat is not None), False)

    def eff_saved(self, up_to: int, var: str) -> str:
        return next((self.frames[i].saved[var] for i in range(up_to, -1, -1) if var in self.frames[i].saved), "")

    def lookup_saved(self, var: str, qual: str) -> str:
        if qual == "global": return self.frames[0].saved.get(var, "")
        if qual == "script": return self.frames[1].saved.get(var, "") if len(self.frames) > 1 else ""
        return self.frames[-1].saved.get(var, "") if qual in ("local", "private") else self.eff_saved(len(self.frames) - 1, var)

    def scope_idx(self, scope: str) -> int:
        if scope == "global": return 0
        if scope == "script": return 1 if len(self.frames) > 1 else 0
        return max(0, len(self.frames) - 1 - int(scope[3:])) if scope.startswith("up:") else len(self.frames) - 1

    def set_eap(self, scope: str, val: str) -> None:
        idx = self.scope_idx(scope)
        self.frames[idx].eap = val
        if idx == 0 and val == "silent" and len(self.frames) > 1 and self.frames[1].eap != "silent":
            self.frames[1].eap = None

    def set_nat(self, scope: str, val: bool) -> None: self.frames[self.scope_idx(scope)].nat = val
    def set_saved(self, scope: str, var: str, val: str) -> None: self.frames[self.scope_idx(scope)].saved[var] = val


def join_pwsh_states(a: PwshFlowState, b: PwshFlowState) -> PwshFlowState:
    frames = []
    for i in range(min(len(a.frames), len(b.frames))):
        fa, fb = a.frames[i], b.frames[i]
        je = fa.eap if fa.eap == fb.eap else ("silent" if "silent" in (a.eff_eap(i), b.eff_eap(i)) else "unknown")
        jn = fa.nat if fa.nat == fb.nat else (a.eff_nat(i) and b.eff_nat(i))
        js = {k: (va if (va := a.eff_saved(i, k)) == (vb := b.eff_saved(i, k)) else ("silent" if "silent" in (va, vb) else "")) for k in fa.saved.keys() | fb.saved.keys()}
        frames.append(PwshScopeFrame(je, jn, js))
    return PwshFlowState(frames, a.fn, a.cap)


def lookup_top_def(top_defs: dict[str, list[tuple[int, int]]], name: str, max_step: int) -> int | None:
    return next((fidx for s, fidx in reversed(top_defs.get(name, ())) if s <= max_step), None)


def _tarjan_sccs(n: int, callees: list[list[int]]) -> list[list[int]]:
    idx_c, indices, low, on_st, tstack, sccs = 0, [-1] * n, [0] * n, [False] * n, [], []
    for start in range(n):
        if indices[start] != -1: continue
        cstack = [(start, 0)]
        indices[start] = low[start] = idx_c; idx_c += 1
        tstack.append(start); on_st[start] = True
        while cstack:
            u, ei = cstack[-1]
            if ei < len(callees[u]):
                cstack[-1], v = (u, ei + 1), callees[u][ei]
                if indices[v] == -1:
                    indices[v] = low[v] = idx_c; idx_c += 1
                    tstack.append(v); on_st[v] = True; cstack.append((v, 0))
                elif on_st[v] and indices[v] < low[u]:
                    low[u] = indices[v]
            else:
                cstack.pop()
                if cstack and low[u] < low[cstack[-1][0]]: low[cstack[-1][0]] = low[u]
                if low[u] == indices[u]:
                    comp = []
                    while True:
                        w = tstack.pop(); on_st[w] = False; comp.append(w)
                        if w == u: break
                    sccs.append(comp)
    return sccs


def _find_func_body(seq: list[Token], i: int) -> Token | None:
    j, n = i + 2, len(seq)
    while j < n and seq[j].k == "nl":
        j += 1
    if j < n and seq[j].k == "grp" and seq[j].op == "(":
        j += 1
        while j < n and seq[j].k == "nl":
            j += 1
    return seq[j] if j < n and seq[j].k == "grp" and seq[j].op == "{" else None


def _scan_calls_in_stmts(seq: list[Token], by_body_s: dict[int, int], fdefs: list[FuncDef]):
    calls, local_vis, work = [], {}, [(seq, True)]
    while work:
        cur_seq, can_reg = work.pop()
        for raw_z in group_stmts(cur_seq):
            z, _ = strip_leading_cast(raw_z)
            if not z:
                continue
            kw = z[0].v if z[0].k == "kw" else ""
            if kw in ("function", "filter", "workflow"):
                if can_reg and (b := next((t for t in z if t.k == "grp" and t.op == "{"), None)) is not None and b.s in by_body_s:
                    local_vis[fdefs[by_body_s[b.s]].clean_lower] = by_body_s[b.s]
                continue
            for p in split_tokens(z, PIPE_OPS)[0]:
                ht, args, _ = cmd_head(p)
                if ht is not None:
                    nm, is_q = cmd_name(ht), is_qualified_cmd(ht)
                    calls.append((nm, None if is_q else local_vis.get(nm), ht, args, is_q))
            for tok in z:
                if tok.kids is not None:
                    work.append((tok.kids, False))
                work.extend((sub.kids, False) for sub in tok.subs if sub.kids is not None)
            if can_reg and kw in ("exit", "throw", "return"):
                break
    return calls


def _extract_functions(root: list[Token], extra_gates: list[tuple[str, ...]]):
    fdefs: list[FuncDef] = []
    by_body_s: dict[int, int] = {}
    for seq in token_lists(root):
        for i in range(len(seq) - 1):
            tok, nm = seq[i], seq[i + 1]
            if tok.k == "kw" and tok.v in ("function", "filter", "workflow") and nm.k in ("word", "id", "str") and not nm.dyn and (body := _find_func_body(seq, i)) is not None:
                idx = len(fdefs)
                fdefs.append(FuncDef(idx, SCOPE_PREFIX_RE.sub("", nm.v.lower()), nm.v, tok.line, body.eline, body))
                by_body_s[body.s] = idx
    top_defs: dict[str, list[tuple[int, int]]] = {}
    earliest, step = [_INF_STEP] * len(fdefs), 0

    def record_calls(toks: list[Token], cur_step: int) -> None:
        w = [toks]
        while w:
            for z in group_stmts(w.pop()):
                z, _ = strip_leading_cast(z)
                if not z or (z[0].k == "kw" and z[0].v in ("function", "filter", "workflow")):
                    continue
                for p in split_tokens(z, PIPE_OPS)[0]:
                    ht, _, _ = cmd_head(p)
                    if ht is not None and not is_qualified_cmd(ht) and (fi := lookup_top_def(top_defs, cmd_name(ht), cur_step)) is not None and cur_step < earliest[fi]:
                        earliest[fi] = cur_step
                for t in z:
                    if t.kids is not None:
                        w.append(t.kids)
                    w.extend(s.kids for s in t.subs if s.kids is not None)

    def walk_top(seq: list[Token], uncond: bool, depth: int) -> None:
        nonlocal step
        if depth > MAX_DEPTH:
            return
        for raw_z in group_stmts(seq):
            z, _ = strip_leading_cast(raw_z)
            if not z:
                continue
            if len(z) == 1 and z[0].k == "grp" and z[0].op in ("(", "$(", "@("):
                walk_top(z[0].kids or [], uncond, depth + 1)
                continue
            if z[0].k == "inv" and z[0].v == "." and len(z) == 2 and z[1].k == "grp" and z[1].op == "{":
                walk_top(z[1].kids or [], uncond, depth + 1)
                continue
            kw = z[0].v if z[0].k == "kw" else ""
            if kw in ("function", "filter", "workflow"):
                if uncond and (b := next((t for t in z if t.k == "grp" and t.op == "{"), None)) is not None and b.s in by_body_s:
                    step += 1
                    fd = fdefs[by_body_s[b.s]]
                    top_defs.setdefault(fd.clean_lower, []).append((step, fd.idx))
                continue
            if kw == "if":
                for cond, body, truth in _live_branches(z):
                    if cond is not None:
                        record_calls(cond.kids or [], step)
                    walk_top(body.kids or [], uncond and truth == "true", depth + 1)
                continue
            record_calls(z, step)
            if uncond and kw in ("exit", "throw", "return"):
                break

    walk_top(root, True, 0)
    fn_calls = [_scan_calls_in_stmts(fd.body.kids or [], by_body_s, fdefs) for fd in fdefs]
    pq, settled = [(s, i) for i, s in enumerate(earliest) if s < _INF_STEP], [False] * len(fdefs)
    heapq.heapify(pq)
    while pq:
        t, u = heapq.heappop(pq)
        if settled[u]:
            continue
        settled[u] = True
        for nm, loc, _, _, is_q in fn_calls[u]:
            if not is_q and (v := loc if loc is not None else lookup_top_def(top_defs, nm, t)) is not None and t < earliest[v]:
                earliest[v] = t
                heapq.heappush(pq, (t, v))
    fn_vis_step = [s if s < _INF_STEP else step for s in earliest]
    kinds, callees, callers = [""] * len(fdefs), [[] for _ in fdefs], [set() for _ in fdefs]
    for u, calls in enumerate(fn_calls):
        seen_c: set[int] = set()
        for nm, loc, ht, args, is_q in calls:
            tgt = None if is_q else (loc if loc is not None else lookup_top_def(top_defs, nm, fn_vis_step[u]))
            if tgt is not None:
                if tgt not in seen_c:
                    seen_c.add(tgt)
                    callees[u].append(tgt)
                callers[tgt].add(u)
            elif (g := classify_builtin_gate(ht, args, extra_gates)) is not None:
                if g[0] == "cmdlet" or kinds[u] != "cmdlet":
                    kinds[u] = "cmdlet" if g[0] == "cmdlet" else "wrapped"
    for target_kind in ("cmdlet", "wrapped"):
        q = deque(i for i, k in enumerate(kinds) if k == target_kind)
        while q:
            for caller in callers[q.popleft()]:
                if (target_kind == "cmdlet" and kinds[caller] != "cmdlet") or (target_kind == "wrapped" and not kinds[caller]):
                    kinds[caller] = target_kind
                    q.append(caller)
    return fdefs, by_body_s, top_defs, fn_vis_step, kinds, _tarjan_sccs(len(fdefs), callees)


def _compute_guards(root: list[Token]) -> set[str]:
    direct, deps = set(), {}

    def add_vars(toks: list[Token], target: set[str]) -> None:
        for tok in flat_tokens(toks):
            for nm in tok.names:
                if (b := var_scope(nm)[1]) != "null":
                    target.add(b)

    def walk_g(seq: list[Token], depth: int) -> None:
        if depth > MAX_DEPTH:
            return
        for raw_z in group_stmts(seq):
            z, is_void = strip_leading_cast(raw_z)
            if is_void or not z:
                continue
            if len(z) == 1 and z[0].k == "grp" and z[0].op in ("(", "$(", "@("):
                walk_g(z[0].kids or [], depth + 1)
                continue
            kw = z[0].v if z[0].k == "kw" else ""
            if kw == "if":
                for cond, body, _ in _live_branches(z):
                    if cond is not None and any(not is_discard_stmt(s) for s in group_stmts(body.kids or [])):
                        add_vars([cond], direct)
                    walk_g(body.kids or [], depth + 1)
                continue
            if kw in ("exit", "return", "throw"):
                add_vars(z[1:], direct)
                continue
            if kw in ("function", "filter", "workflow", "param"):
                for tok in z:
                    if tok.k == "grp" and tok.op == "(":
                        for ch in split_tokens([t for t in (tok.kids or []) if t.k != "nl"], frozenset({","}))[0]:
                            if ch: walk_g(ch, depth + 1)
                    elif tok.k == "grp" and tok.op == "{":
                        walk_g(tok.kids or [], depth + 1)
                continue
            if kw in CTRL_KWS or kw == "trap" or kw in BLOCK_KWS:
                for tok in z:
                    if tok.k == "grp" and tok.op == "(":
                        add_vars([tok], direct)
                    elif tok.k == "grp" and tok.op == "{":
                        walk_g(tok.kids or [], depth + 1)
                continue
            if is_discard_stmt(raw_z):
                continue
            targets, rhs = extract_assign_chain(z)
            if targets:
                rhs_clean, _ = strip_leading_cast(rhs)
                if rhs_clean and rhs_clean[0].k == "kw" and rhs_clean[0].v in CTRL_KWS:
                    walk_g(rhs_clean, depth + 1)
                else:
                    for _, lhs_base in targets:
                        if lhs_base != "null":
                            add_vars(rhs, deps.setdefault(lhs_base, set()))
                continue
            if (eq := find_assign_eq(z)) is not None and z[0].k == "var":
                if (lhs_base := var_scope(z[0].v)[1]) != "null":
                    add_vars(z[eq + 1 :], deps.setdefault(lhs_base, set()))
                continue
            add_vars(z, direct)

    walk_g(root, 0)
    q = deque(direct)
    while q:
        for v in deps.get(q.popleft(), ()):
            if v not in direct:
                direct.add(v)
                q.append(v)
    direct.discard("null")
    return direct
