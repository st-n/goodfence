"""Frozen v0.13.0 configuration types and shared PowerShell helpers (rank 1)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ScriptConfig:
    """Per-language script ratchet configuration ([shell] / [powershell])."""

    gate_commands: tuple[str, ...] = ()
    source_roots: tuple[str, ...] = ()
    allow_suppressions: tuple[str, ...] = ()
    function_warn_lines: int | None = None
    function_fail_lines: int | None = None


DEFAULT_SCRIPT_CONFIG = ScriptConfig()


def _strings(table, name):
    values = table.get(name, [])
    if not isinstance(values, list) or not all(
        isinstance(v, str) and v.strip() == v and v and not any(ord(c) < 32 or ord(c) == 127 for c in v)
        for v in values
    ):
        raise ValueError(f"{name} requires a list of nonempty strings")
    return tuple(values)


def parse_script(doc: dict, lang: str) -> ScriptConfig:
    row = doc.get(lang, {})
    if not isinstance(row, dict) or row.keys() - ScriptConfig.__dataclass_fields__.keys():
        raise ValueError(f"invalid [{lang}] configuration")
    warn, fail = row.get("function_warn_lines"), row.get("function_fail_lines")
    if not (warn is fail is None or type(warn) is type(fail) is int and 0 < warn <= fail <= 0xFFFFFFFF):
        raise ValueError(f"[{lang}] requires both positive function limits, warn <= fail, or neither")
    roots = _strings(row, "source_roots")
    for root in roots:
        if set(root) & set(r"\:*?[]") or root != "." and any(p in ("", ".", "..") for p in root.split("/")):
            raise ValueError(f"[{lang}] source_roots must be repository-relative directories")
    return ScriptConfig(_strings(row, "gate_commands"), roots, _strings(row, "allow_suppressions"), warn, fail)


def parse_hooks(doc: dict) -> tuple[str, ...]:
    row = doc.get("hooks", {})
    if not isinstance(row, dict) or row.keys() - {"allow_orphan_refs"}:
        raise ValueError("invalid [hooks] configuration")
    refs = _strings(row, "allow_orphan_refs")
    for ref in refs:
        if (
            not ref.startswith("refs/") or ref.endswith(".") or ".." in ref or "@{" in ref
            or set(ref) & set(" ~^:?*[\\")
            or any(not p or p.startswith(".") or p.endswith(".lock") for p in ref.split("/"))
        ):
            raise ValueError("[hooks] allow_orphan_refs requires exact refs/* names")
    return refs


def format_scripts(shell: ScriptConfig, powershell: ScriptConfig, refs: tuple[str, ...]) -> list[str]:
    from goodfence.config_values import toml_str

    def array(values):
        return "[" + ", ".join(map(toml_str, values)) + "]"

    lines = []
    for lang, cfg in (("shell", shell), ("powershell", powershell)):
        if cfg != DEFAULT_SCRIPT_CONFIG:
            lines.append(f"[{lang}]")
            for key in ScriptConfig.__dataclass_fields__:
                value = getattr(cfg, key)
                if value:
                    lines.append(f"{key} = {array(value) if isinstance(value, tuple) else value}")
            lines.append("")
    if refs:
        lines.extend(("[hooks]", f"allow_orphan_refs = {array(refs)}", ""))
    return lines


def diff_scripts(old, new, loosened: list[str], tightened: list[str]) -> None:
    def compare_set(name, before, after, permission):
        for item in sorted(set(after) - set(before)):
            (loosened if permission else tightened).append(f"config.{name} added `{item}`")
        for item in sorted(set(before) - set(after)):
            (tightened if permission else loosened).append(f"config.{name} removed `{item}`")

    compare_set("hooks.allow_orphan_refs", old.allow_orphan_refs, new.allow_orphan_refs, True)
    for lang in ("shell", "powershell"):
        left, right = getattr(old, lang), getattr(new, lang)
        for key in ("gate_commands", "allow_suppressions"):
            compare_set(f"{lang}.{key}", getattr(left, key), getattr(right, key), key == "allow_suppressions")
        if left.source_roots != right.source_roots:
            loosened.append(f"config.{lang}.source_roots changed")
        for key in ("function_warn_lines", "function_fail_lines"):
            a, b = getattr(left, key), getattr(right, key)
            if a != b:
                change = "removed" if b is None else "added" if a is None else "raised" if b > a else "lowered"
                (loosened if change in ("removed", "raised") else tightened).append(f"config.{lang}.{key} {change}")


PWSH_WS_STR = "\t\n\x0b\x0c\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
PWSH_WS_SET = frozenset(PWSH_WS_STR)
PWSH_DASH = "-–—―"
PWSH_PIPE_OPS = frozenset({"|", "||", "&&"})
_SV_SWITCHES = frozenset({
    "passthru", "force", "confirm", "whatif", "verbose", "debug", "vb", "db", "wi", "cf",
    "readonly", "constant", "allscope",
})
_HEADER_KWS = frozenset({
    "if", "elseif", "else", "try", "catch", "finally", "trap", "foreach", "for",
    "while", "until", "do", "switch", "begin", "process", "end", "clean", "dynamicparam",
})
_COND_KWS = frozenset({"if", "elseif", "while", "until", "foreach", "for", "switch"})
_MULT_POW = {"k": 1, "m": 2, "g": 3, "t": 4, "p": 5}
_VAR_SCOPE_PFXS = frozenset({"variable", "global", "script", "local", "private"})


def strip_pwsh_ws(text: str) -> str:
    return text.strip(PWSH_WS_STR)


def split_pwsh_ws(text: str) -> list[str]:
    out, start = [], -1
    for idx, ch in enumerate(text):
        if ch in PWSH_WS_SET:
            if start >= 0:
                out.append(text[start:idx])
                start = -1
        elif start < 0:
            start = idx
    if start >= 0:
        out.append(text[start:])
    return out


def flat_tokens(toks):
    """Depth-first pre-order iteration over PowerShell tokens, group kids, and subexpressions."""
    stack = [(toks, 0)]
    while stack:
        seq, idx = stack[-1]
        if idx >= len(seq):
            stack.pop()
            continue
        tok = seq[idx]
        stack[-1] = (seq, idx + 1)
        yield tok
        for sub in reversed(tok.subs):
            if sub.kids:
                stack.append((sub.kids, 0))
        if tok.kids:
            stack.append((tok.kids, 0))


def token_lists(toks):
    """Yield every PowerShell token list (root, group kids, subexpression kids)."""
    stack = [toks]
    while stack:
        seq = stack.pop()
        yield seq
        for tok in seq:
            if tok.kids is not None:
                stack.append(tok.kids)
            stack.extend(sub.kids for sub in tok.subs if sub.kids is not None)


def iter_stmts(toks):
    """Split a PowerShell token list into statements on newlines and semicolons."""
    cur = []
    for tok in toks:
        if tok.k == "nl" or (tok.k == "op" and tok.v == ";"):
            if cur:
                yield cur
                cur = []
        else:
            cur.append(tok)
    if cur:
        yield cur


def split_tokens(stmt, ops):
    """Split a PowerShell statement on operator values in ops."""
    out, seps = [[]], []
    for tok in stmt:
        if tok.k == "op" and tok.v in ops:
            out.append([])
            seps.append(tok.v)
        else:
            out[-1].append(tok)
    return out, seps


def var_scope_qual(vname: str) -> tuple[str, str, str]:
    """Strip variable:/global:/script:/local:/private: repeatedly -> (scope, base, explicit_qual)."""
    scope, qual, rest = "local", "", vname.lower()
    while ":" in rest:
        pfx, tail = rest.split(":", 1)
        if pfx == "variable":
            rest = tail.lstrip("\\/")
        elif pfx in ("global", "script", "local", "private"):
            scope = "local" if pfx == "private" else pfx
            qual = pfx
            rest = tail
        else:
            break
    return scope, rest, qual


def var_scope(vname: str) -> tuple[str, str]:
    sc, base, _ = var_scope_qual(vname)
    return sc, base


def is_qualified_cmd(head_tok) -> bool:
    """Return True if head_tok has a path or module qualifier (/, \\)."""
    if head_tok is None or head_tok.dyn or head_tok.k in ("var", "grp"):
        return False
    return "/" in head_tok.v or "\\" in head_tok.v


def strip_leading_cast(toks):
    """Strip leading PowerShell type casts like [void] or [int] (never [Type]::Member)."""
    cur, is_void = list(toks), False
    while len(cur) >= 4 and cur[0].k == "op" and cur[0].v == "[":
        j, depth, ok = 1, 1, True
        while j < len(cur) and depth > 0:
            t = cur[j]
            if t.k == "op" and t.v == "[":
                depth += 1
            elif t.k == "op" and t.v == "]":
                depth -= 1
            elif not (t.k == "id" or (t.k == "op" and t.v in (".", "+", ","))):
                ok = False
                break
            j += 1
        if not ok or depth != 0 or j >= len(cur):
            break
        if j + 1 < len(cur) and cur[j].k == "op" and cur[j].v == ":" and cur[j + 1].k == "op" and cur[j + 1].v == ":":
            break
        if "".join(t.v for t in cur[1 : j - 1]).lower() in ("void", "system.void"):
            is_void = True
        cur = cur[j:]
    return cur, is_void


def unwrap_single_cmd_group(part):
    if len(part) != 1 or part[0].k != "grp" or part[0].op not in ("(", "$(", "@("):
        return None
    stmts = group_stmts(part[0].kids or [])
    if len(stmts) != 1 or any(t.k == "op" and t.v in PWSH_PIPE_OPS for t in stmts[0]):
        return None
    s0, _ = strip_leading_cast(stmts[0])
    if not s0 or s0[0].k == "kw" or find_assign_eq(s0) is not None:
        return None
    idx = 1 if s0[0].k == "inv" else 0
    if idx >= len(s0):
        return None
    h = s0[idx]
    if h.k == "word" or (idx == 1 and h.k in ("str", "var")):
        return stmts[0]
    return None


def find_assign_eq(toks):
    if len(toks) < 3 or toks[0].k not in ("var", "op", "id", "str"):
        return None
    for idx, t in enumerate(toks):
        if t.k == "op" and t.v == "=":
            return idx
        if t.k in ("kw", "grp") or (t.k == "op" and t.v in PWSH_PIPE_OPS):
            return None
    return None


def extract_assign_chain(toks):
    """Extract chained `$a = $b = rhs` -> ([(scope, base), ...], rhs_toks)."""
    targets, cur = [], list(toks)
    while True:
        c, _ = strip_leading_cast(cur)
        if len(c) >= 3 and c[0].k == "var" and c[1].k == "op" and c[1].v == "=":
            targets.append(var_scope(c[0].v))
            cur = c[2:]
        else:
            return targets, cur


def cmd_head(part):
    """Extract (head_token, args, invocation_op) from a pipeline element."""
    p, _ = strip_leading_cast(part)
    for _ in range(64):
        if not p:
            return None, [], ""
        unwrapped = unwrap_single_cmd_group(p)
        if unwrapped is not None:
            p, _ = strip_leading_cast(unwrapped)
            continue
        if p[0].k == "kw":
            p, _ = strip_leading_cast(p[1:])
            continue
        eq_idx = find_assign_eq(p)
        if eq_idx is not None:
            p, _ = strip_leading_cast(p[eq_idx + 1 :])
            continue
        break
    inv = p.pop(0).v if p and p[0].k == "inv" else ""
    if not p:
        return None, [], inv
    head_tok = p[0]
    if head_tok.k == "word" or (inv and head_tok.k in ("str", "var", "grp")):
        return head_tok, p[1:], inv
    return None, [], inv


def cmd_name(head_tok) -> str:
    """Return normalized lowercase basename of a static command head, or '\\0'."""
    if head_tok is None or head_tok.dyn or head_tok.k in ("var", "grp"):
        return "\0"
    return head_tok.v.replace("\\", "/").split("/")[-1].lower()


def norm_stmt_tokens(stmt) -> list[str]:
    """Normalize statement tokens for clone detection and bypass comparison."""
    out, first = [], True
    for tok in flat_tokens(stmt):
        if tok.k == "kw":
            out.append(tok.v)
        elif tok.k == "word":
            out.append(tok.v.lower() if first and not tok.dyn else "S")
            first = False
        elif tok.k == "par":
            out.append("-" + tok.v)
        elif tok.k in ("str", "redir"):
            out.append("S")
        elif tok.k == "id":
            out.append("N" if tok.v[:1].isdigit() else tok.v.lower())
        elif tok.k == "var":
            out.append("$")
        elif tok.k == "grp":
            out.append(tok.op)
            first = True
        elif tok.k in ("op", "inv"):
            out.append(tok.v)
        if tok.k in ("op", "kw") and tok.v in ("|", "=", "||", "&&", ";"):
            first = True
    return out


def _consume_num_suffix(s: str, i: int, allow_d: bool) -> tuple[int, int] | None:
    n = len(s)
    if i < n and s[i] in "uU":
        i += 1
        if i < n and s[i] in "lsynLSYN":
            i += 1
    elif i < n and (s[i] in "lsynLSYN" or (allow_d and s[i] in "dD")):
        i += 1
    mp = 0
    if i + 2 == n and s[i].lower() in _MULT_POW and s[i + 1] in "bB":
        mp = _MULT_POW[s[i].lower()]
        i += 2
    return (i, mp) if i == n else None


def _parse_pwsh_num_parts(raw: str):
    """Parse PowerShell number -> (ea_code, exit_i32_or_none) or None if not numeric."""
    s = strip_pwsh_ws(raw)
    if not s:
        return None
    neg = s[0] in PWSH_DASH
    if neg or s[0] == "+":
        s = s[1:]
    if not s:
        return None
    n = len(s)
    if s[:2] in ("0x", "0X", "0b", "0B"):
        is_hex = s[1] in "xX"
        valid = "0123456789abcdefABCDEF" if is_hex else "01"
        i = 2
        while i < n and s[i] in valid:
            i += 1
        if i == 2 or (suf := _consume_num_suffix(s, i, not is_hex)) is None:
            return None
        trimmed, mp = s[2:i].lstrip("0"), suf[1]
        if not trimmed:
            return (0, 0)
        ea = 999 if (neg or mp or len(trimmed) > (1 if is_hex else 3)) else (v if 1 <= (v := int(trimmed, 16 if is_hex else 2)) <= 5 else 999)
        if len(trimmed) > (9 if is_hex else 33):
            return (ea, None)
        ex = int(trimmed, 16 if is_hex else 2) * (1024**mp)
        ex = -ex if neg else ex
        return (ea, ex if -2147483648 <= ex <= 2147483647 else None)
    i = 0
    while i < n and "0" <= s[i] <= "9":
        i += 1
    int_part, frac_part = s[:i], ""
    if i < n and s[i] == ".":
        f0 = i = i + 1
        while i < n and "0" <= s[i] <= "9":
            i += 1
        frac_part = s[f0:i]
    if not int_part and not frac_part:
        return None
    exp_val = 0
    if i < n and s[i] in "eE":
        i += 1
        exp_neg = i < n and s[i] == "-"
        if i < n and s[i] in "+-":
            i += 1
        e0 = i
        while i < n and "0" <= s[i] <= "9":
            i += 1
        if i == e0:
            return None
        ed = s[e0:i].lstrip("0")
        exp_val = 0 if not ed else (1_000_000 if len(ed) > 6 else int(ed)) * (-1 if exp_neg else 1)
    if (suf := _consume_num_suffix(s, i, True)) is None:
        return None
    raw_m, mp = (int_part + frac_part).lstrip("0"), suf[1]
    if not raw_m:
        return (0, 0)
    sig = raw_m.rstrip("0")
    ea = 999 if (neg or mp) else (v if len(sig) == 1 and exp_val - len(frac_part) + (len(raw_m) - len(sig)) == 0 and 1 <= (v := int(sig)) <= 5 else 999)
    exp = exp_val - len(frac_part)
    if len(raw_m) + exp > 11:
        return (ea, None)
    if len(raw_m) + exp < -17:
        return (ea, 0)
    head, extra = raw_m[:18], any(c != "0" for c in raw_m[18:])
    eff_exp = exp + max(0, len(raw_m) - 18)
    num = int(head) * (1024**mp)
    if eff_exp >= 0:
        if eff_exp > 12:
            return (ea, None)
        q = num * (10**eff_exp)
    elif -eff_exp > 38:
        q = 0
    else:
        denom = 10 ** (-eff_exp)
        q, rem = divmod(num, denom)
        twice = rem * 2
        if twice > denom or (twice == denom and (extra or (q & 1))):
            q += 1
    ex = -q if neg else q
    return (ea, ex if -2147483648 <= ex <= 2147483647 else None)


def parse_pwsh_number(raw: str) -> int | None:
    """Parse a PowerShell numeric literal -> 0, exact 1..5, or 999 (other nonzero), else None."""
    p = _parse_pwsh_num_parts(raw)
    return None if p is None else p[0]


def eval_literal(toks, depth: int = 0):
    """Evaluate PowerShell literal tokens -> ('num'|'str'|'enum'|'bool'|'null'|'unk', value)."""
    if depth > 64:
        return ("unk", None)
    ts, is_void = strip_leading_cast([t for t in toks if t.k != "nl"])
    if is_void:
        return ("null", None)
    if len(ts) == 1 and ts[0].k == "grp" and ts[0].op in ("(", "$(", "@("):
        kids = [t for t in (ts[0].kids or []) if t.k != "nl"]
        return ("unk", None) if any(t.k == "op" and t.v == ";" for t in kids) else eval_literal(kids, depth + 1)
    if not ts:
        return ("unk", None)
    if len(ts) >= 6 and ts[0].k == "op" and ts[0].v == "[":
        j, db = 1, 1
        while j < len(ts) and db > 0:
            db += (1 if ts[j].k == "op" and ts[j].v == "[" else -1 if ts[j].k == "op" and ts[j].v == "]" else 0)
            j += 1
        if db == 0 and j + 3 == len(ts) and ts[j].v == ":" and ts[j + 1].v == ":" and ts[j + 2].k in ("id", "word") and not ts[j + 2].dyn:
            return ("enum", ts[j + 2].v)
    if len(ts) == 1:
        t = ts[0]
        if t.k == "var" and not t.op:
            b = var_scope(t.v)[1]
            return ("bool", True) if b == "true" else ("bool", False) if b == "false" else ("null", None) if b == "null" else ("unk", None)
        if t.k == "str" and not t.dyn:
            return ("str", t.v)
        if t.k in ("id", "word") and not t.dyn:
            if (np := _parse_pwsh_num_parts(t.v)) is not None:
                return ("num", np)
            return ("str", t.v) if t.k == "word" else ("unk", None)
        return ("unk", None)
    if ts[0].k == "op" and (ts[0].v == "+" or ts[0].v in PWSH_DASH) and len(ts) == 2 and ts[1].k == "grp" and ts[1].op in ("(", "$(", "@("):
        lk, lv = eval_literal([ts[1]], depth + 1)
        if lk != "num":
            return ("unk", None)
        if ts[0].v == "+":
            return ("num", lv)
        neg_ex = None if (lv[1] is None or lv[1] == -2147483648) else -lv[1]
        return ("num", (0 if lv[0] == 0 else 999, neg_ex))
    start = 1 if ts[0].k == "op" and (ts[0].v == "+" or ts[0].v in PWSH_DASH) else 0
    if start < len(ts) and all(not t.dyn and (t.k in ("id", "word") or (t.k == "op" and t.v in (".", "+", "-"))) for t in ts[start:]):
        if all(ts[k].e == ts[k + 1].s for k in range(start, len(ts) - 1)):
            sign = ("-" if ts[0].v in PWSH_DASH else "+") if start else ""
            if (np := _parse_pwsh_num_parts(sign + "".join(t.v for t in ts[start:]))) is not None:
                return ("num", np)
    parts, seps = split_tokens(ts, frozenset({"+"}))
    if seps and all(parts):
        vals = [eval_literal(p, depth + 1) for p in parts]
        if all(k == "str" for k, _ in vals):
            return ("str", "".join(v for _, v in vals))
    return ("unk", None)


def exit_is_zero(toks) -> bool:
    """B1/B7 unified exit conversion predicate for exit, LASTEXITCODE, traps, and finally."""
    ts = [t for t in toks if t.k != "nl"]
    if not ts:
        return True
    lk, lv = eval_literal(ts)
    if lk == "null" or (lk == "bool" and lv is False):
        return True
    if lk == "num":
        return lv[1] is None or (lv[1] & 0xFF) == 0
    if lk == "str":
        if not strip_pwsh_ws(lv):
            return True
        np = _parse_pwsh_num_parts(lv)
        return np is None or np[1] is None or (np[1] & 0xFF) == 0
    return False


def nat_pref_is_true(toks) -> bool:
    lk, lv = eval_literal(toks)
    return (lk == "bool" and lv is True) or (lk == "num" and lv[0] != 0)


def consume_comma_list(args, k: int) -> int:
    """Advance k past a comma-separated parameter value list."""
    n = len(args)
    while k < n and args[k].k == "op" and args[k].v == ",":
        k += 1
    if k < n and args[k].k != "par":
        k += 1
        while k < n and args[k].k == "op" and args[k].v == ",":
            while k < n and args[k].k == "op" and args[k].v == ",":
                k += 1
            if k < n and args[k].k != "par":
                k += 1
            else:
                break
    return k


def parse_set_var(cmd: str, args):
    """Parse Set/New/Clear-Variable and Set/New-Item -> (base_var, scope, val_toks) | None."""
    name_tok, val_tok, scope_tok, pos = None, None, None, []
    is_item = cmd in ("set-item", "si", "new-item", "ni")
    is_clear = cmd in ("clear-variable", "clv")
    k, n = 0, len(args)
    while k < n:
        a = args[k]
        if a.k == "redir":
            k += 1
        elif a.k == "par":
            p = a.v
            if (is_item and (p == "lp" or (p and ("path".startswith(p) or "literalpath".startswith(p))))) or (not is_item and p and "name".startswith(p)):
                name_tok, k = (args[k + 1] if k + 1 < n else None), k + 2
            elif not is_clear and len(p) >= 2 and "value".startswith(p):
                val_tok, k = (args[k + 1] if k + 1 < n else None), k + 2
            elif not is_item and p and "scope".startswith(p):
                scope_tok, k = (args[k + 1] if k + 1 < n else None), k + 2
            elif p in _SV_SWITCHES and a.op != ":":
                k += 1
            else:
                k = consume_comma_list(args, k + 1)
        else:
            pos.append(a)
            k += 1
    if name_tok is None and pos:
        name_tok = pos.pop(0)
    if not is_clear and val_tok is None and pos:
        val_tok = pos.pop(0)
    if name_tok is None:
        return None
    nk, nv = eval_literal([name_tok])
    if nk != "str":
        return None
    raw_name = strip_pwsh_ws(nv).lower()
    if is_item:
        if not raw_name.startswith("variable:"):
            return None
        raw_name = raw_name[9:].lstrip("\\/")
    scope, raw_name = var_scope(raw_name)
    if scope_tok is not None:
        sk, sv = eval_literal([scope_tok])
        if sk == "str":
            sl = strip_pwsh_ws(sv).lower()
            if sl in ("global", "script", "local", "private"):
                scope = "local" if sl == "private" else sl
        elif sk == "num":
            scope = "local" if sv[0] == 0 else f"up:{sv[0]}"
    return raw_name, scope, ([] if is_clear or val_tok is None else [val_tok])


def _needs_brace(z) -> tuple[bool, bool]:
    if z[0].k == "kw" and z[0].v in ("function", "filter", "workflow"):
        return (False, False) if any(t.k == "grp" and t.op == "{" for t in z) else (not any(t.k == "grp" and t.op == "(" for t in z), True)
    for i in range(len(z) - 1, -1, -1):
        if z[i].k == "grp" and z[i].op == "{":
            return False, False
        if z[i].k == "kw" and z[i].v in _HEADER_KWS:
            return (z[i].v in _COND_KWS and not any(t.k == "grp" and t.op == "(" for t in z[i + 1 :])), True
    return False, False


def group_stmts(seq):
    """Split tokens into logical statements, joining Allman { and catch/finally/else/elseif."""
    raw, cur, after_semi = [], [], False
    for tok in seq:
        if tok.k == "nl" or (tok.k == "op" and tok.v == ";"):
            if cur:
                raw.append((cur, after_semi))
                cur = []
            after_semi = tok.k == "op" and tok.v == ";"
        else:
            cur.append(tok)
    if cur:
        raw.append((cur, after_semi))
    out, idx = [], 0
    while idx < len(raw):
        z = list(raw[idx][0])
        idx += 1
        while idx < len(raw):
            nxt, semi = raw[idx]
            if nxt[0].k == "kw" and (nxt[0].v in ("catch", "finally", "else", "elseif") or (z[0].k == "kw" and z[0].v == "do" and nxt[0].v in ("while", "until"))):
                z.extend(nxt)
                idx += 1
                continue
            if not semi:
                want_p, want_b = _needs_brace(z)
                if (want_p and nxt[0].k == "grp" and nxt[0].op == "(") or (want_b and nxt[0].k == "grp" and nxt[0].op == "{"):
                    z.extend(nxt)
                    idx += 1
                    continue
            break
        out.append(z)
    return out


def cond_truth(cond_tok) -> str:
    if cond_tok is None or cond_tok.k != "grp" or cond_tok.op != "(":
        return "unknown"
    lk, lv = eval_literal(cond_tok.kids or [])
    if (lk == "bool" and lv is True) or (lk == "num" and lv[0] != 0):
        return "true"
    return "false" if (lk == "bool" and lv is False) or (lk == "num" and lv[0] == 0) or lk == "null" else "unknown"


def split_if_branches(z):
    branches, k, n = [], 0, len(z)
    while k < n:
        t = z[k]
        if t.k == "kw" and t.v in ("if", "elseif"):
            cond = z[k + 1] if k + 1 < n and z[k + 1].k == "grp" and z[k + 1].op == "(" else None
            j = k + (2 if cond is not None else 1)
            if j < n and z[j].k == "grp" and z[j].op == "{":
                branches.append((cond, z[j]))
                k = j + 1
                continue
        elif t.k == "kw" and t.v == "else" and k + 1 < n and z[k + 1].k == "grp" and z[k + 1].op == "{":
            branches.append((None, z[k + 1]))
            k += 2
            continue
        k += 1
    return branches


def split_try_parts(z):
    try_body, handlers, k, n = None, [], 0, len(z)
    while k < n:
        t = z[k]
        if t.k == "kw" and ((t.v == "try" and try_body is None) or t.v in ("catch", "finally")):
            blk = next((x for x in z[k + 1 :] if x.k == "grp" and x.op == "{"), None)
            if blk is not None:
                if t.v == "try":
                    try_body = blk
                else:
                    handlers.append((t.v, blk))
                k = z.index(blk, k + 1) + 1
                continue
        k += 1
    return try_body, handlers
