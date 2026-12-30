"""Bash/POSIX shell gate-bypass analyzer core (rank 2): tree, gates, status, dead code."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import re

from goodfence.langs._script_common import (
    _ASCII_SH_WS, _ENV_ASSIGN_RE, CLOSERS, INTERP_RE, MODS, MULTI_SUB_TOOLS, OPENERS, RUN2,
    SEGMENTS, SHEBANG_E_RE, SHELLS, STEMS, SUB, TOOLS, Item, LexResult, SimpleCmd, eval_arith_i64,
    exit_class, parse_shell_cmd, parse_signed_dec_i64, resolve_static_word, set_flags, shopt_flags,
    stem_gate, strip_wrappers,
)
from goodfence.langs._shell_lex import ShellLimit, Word
from goodfence.script_config import ScriptConfig

RULE_BYPASS, RULE_TRAP_WARN, VAR_EVAL_LIMIT = "goodfence-gate-bypass-added", "goodfence-gate-trap-warn", 100_000
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_IFS_WS_RE = re.compile(r"[ \t\n]+")
_ASSIGN_PARAM_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:=|=)")
_TOOL_OPT_ARGS: dict[str, frozenset[str]] = {
    "cargo": frozenset({"-Z", "-C", "--config", "--manifest-path", "--target-dir", "--color"}),
    "go": frozenset({"-C"}), "uv": frozenset({"-p", "--python", "--directory", "--project", "--config-file", "--env-file"}),
    "npx": frozenset({"-p", "--package", "-c"}), "bunx": frozenset({"-p", "--package"}),
    "uvx": frozenset({"-p", "--python", "--from", "--with", "--directory"}),
    **{k: frozenset({"-C", "--prefix", "--dir", "--cwd"}) for k in ("npm", "pnpm", "yarn", "bun")},
}
_RUN2_OPT_ARGS = frozenset({"-p", "-w", "--with", "--python", "--group", "--extra", "--directory", "--project", "--env-file", "--with-editable", "--with-requirements", "--only-group"})
_STATUS_WRAPS = frozenset({"env", "exec", "command", "builtin", "nohup", "time", "setsid"})
_ENV_LONG_ARGS = ("--unset", "--chdir", "--argv0")
_NODE_LONG_ARGS = frozenset({"--require", "--import", "--loader", "--conditions", "--env-file", "--input-type"})


def split_var_name(raw: str) -> str: return re.split(r"[\[+=]", raw, maxsplit=1)[0]
def cmd_head(c: SimpleCmd) -> str: return str(w[0].val).rsplit("/", 1)[-1] if (w := unwrap_cmd_words(c.words)) and not w[0].dyn else ""
def exit_arg_word(uw: list[Word]) -> Word | None: return None if len(uw) <= 1 else ((uw[2] if len(uw) > 2 else None) if (not uw[1].dyn and uw[1].val == "--") else uw[1])
def is_status_var_word(w: Word) -> bool: return w.dyn and w.val == "\0" and w.parts == ["?"] and not w.subs and not w.arith


def unwrap_cmd_words(words: list[Word]) -> list[Word]:
    i = 0
    while i < len(words) and not words[i].dyn and words[i].val.rsplit("/", 1)[-1] in ("command", "builtin") and i + 1 < len(words):
        i += 2 if (i + 2 < len(words) and not words[i + 1].dyn and words[i + 1].val == "--") else 1
    return words[i:]


def unwrap_status_words(words: list[Word]) -> tuple[list[Word], bool]:
    i, is_exec, n = 0, False, len(words)
    for _ in range(16):
        if i >= n or words[i].dyn or (b := words[i].val.rsplit("/", 1)[-1]) not in _STATUS_WRAPS:
            break
        is_exec |= b == "exec"
        j = i + 1
        while j < n and not words[j].dyn:
            v = words[j].val
            if v == "--" or not v.startswith("-") or (v == "-" and b != "env"):
                j += int(v == "--")
                break
            takes = (b == "exec" and v == "-a") or (b == "time" and v in ("-f", "-o", "--format", "--output")) or (
                b == "env" and (v in ("-u", "-C", "-a", *_ENV_LONG_ARGS) or (v.startswith("--") and "=" not in v and len(v) > 2 and any(o.startswith(v) for o in _ENV_LONG_ARGS)))
            )
            j += min(2, n - j) if takes else 1
        while b == "env" and j < n and _ENV_ASSIGN_RE.match(words[j].val) is not None:
            j += 1
        i = j
    return words[i:], is_exec


def parse_python_cmd(args: list[tuple[str, bool]]) -> tuple[str, str | None, list[tuple[str, bool]]]:
    i, n = 0, len(args)
    while i < n:
        val, dyn = args[i]
        if dyn or val in ("--", "-") or not val.startswith("-"):
            j = i + int(not dyn and val == "--")
            return ("script", args[j][0], args[j + 1 :]) if j < n else ("none", None, [])
        if val.startswith("--"):
            i += 2 if ("=" not in val and val == "--check-hash-based-pycs" and i + 1 < n) else 1
            continue
        step = 1
        for pos, ch in enumerate(val[1:]):
            if ch in "WX":
                step = 2 if pos == len(val) - 2 and i + 1 < n else 1
                break
            if ch == "c":
                return "code", None, []
            if ch == "m":
                tail = val[pos + 2 :]
                return ("mod", tail, args[i + 1 :]) if tail else (("mod", args[i + 1][0], args[i + 2 :]) if (i + 1 < n and not args[i + 1][1]) else ("none", None, []))
        i += step
    return "none", None, []


def parse_other_interp(base: str, args: list[tuple[str, bool]]) -> str | None:
    i, n = 0, len(args)
    while i < n:
        val, dyn = args[i]
        if dyn or val in ("--", "-") or not val.startswith("-"):
            j = i + int(not dyn and val == "--")
            return args[j][0] if j < n else None
        if base == "pwsh":
            if val.lower() in ("-c", "-command"):
                return None
            if val.lower() in ("-f", "-file"):
                return args[i + 1][0] if i + 1 < n else None
            i += 1
        elif val.startswith("--"):
            name = val.split("=", 1)[0]
            if base == "node" and name in ("--eval", "--print"):
                return None
            i += 2 if (base == "node" and "=" not in val and name in _NODE_LONG_ARGS and i + 1 < n) else 1
        else:
            step = 1
            for pos, ch in enumerate(val[1:]):
                if (base == "node" and ch in "ep") or (base == "perl" and ch in "eE") or (base == "ruby" and ch == "e"):
                    return None
                if (base == "node" and ch in "rC") or (base == "perl" and ch == "I") or (base == "ruby" and ch in "EIrC"):
                    step = 2 if pos == len(val) - 2 and i + 1 < n else 1
                    break
            i += step
    return None


def _skip_lead_opts(args: list[tuple[str, bool]], opt_args: frozenset[str]) -> list[tuple[str, bool]]:
    i, n = 0, len(args)
    while i < n and not args[i][1] and args[i][0].startswith(("-", "+")):
        if args[i][0] == "--":
            return args[i + 1 :]
        i += 2 if (args[i][0] in opt_args and i + 1 < n) else 1
    return args[i:]


def eval_assign_word(a: Word, env: dict[str, str | None]) -> tuple[str, str | None]:
    lhs, _, rhs_raw = a.raw.partition("=")
    name = split_var_name(a.raw)
    if not name or "[" in lhs or lhs.endswith("+") or a.arr is not None:
        return name, None
    if not a.dyn:
        return name, a.val.partition("=")[2]
    if a.val == name + "=\0" and len(a.arith) == 1 and not a.subs and not a.parts:
        ev = eval_arith_i64(a.arith[0], env)
        return name, (str(ev) if ev is not None else None)
    if a.val == name + "=\0" and len(a.parts) == 1 and not a.subs and not a.arith:
        return name, resolve_static_word(Word(a.line, rhs_raw, "\0", a.quoted, True, list(a.parts)), env)
    return name, None


@dataclass
class _Group:
    open_tok: str
    close_tok: str
    line: int
    fn: tuple[str, int] | None
    segs: list[list[list[tuple[str, bool, list[_Node]]]]] = field(default_factory=lambda: [[]])
    kinds: list[str] = field(default_factory=list)
    sub: bool = False
    hdr_parts: tuple[str, ...] = ()
    hdr_subs: tuple[int, ...] = ()
    hdr_words: tuple[tuple[str, bool], ...] = ()
    arm_pats: list[tuple[tuple[str, bool, bool], ...]] = field(default_factory=lambda: [()])
    arm_terms: list[str] = field(default_factory=lambda: [""])


_Node = SimpleCmd | _Group


@dataclass
class _State:
    e: bool
    e_set: bool = False
    off: tuple[int, str] | None = None
    poff: tuple[int, str] | None = None
    err: bool = False
    clr: tuple[int, str] | None = None
    def copy(self) -> _State: return _State(self.e, self.e_set, self.off, self.poff, self.err, self.clr)


@dataclass
class _BuildFrame:
    grp: _Group
    ao: list[tuple[str, bool, list[_Node]]] = field(default_factory=list)
    pipe: list[_Node] = field(default_factory=list)
    op: str = ""
    neg: bool = False
    cont: bool = False
    bg: bool = False


class ShellAnalyzer:
    def __init__(self, lex_res: LexResult, items_by_list: list[list[Item]], src: str, config: ScriptConfig, parse_trap: Callable[[str], tuple[list[list[Item]], int] | None] | None = None) -> None:
        first = src.split("\n", 1)[0]
        self.shebang_e = first.startswith("#!") and SHEBANG_E_RE.search(first) is not None
        self.lex_res, self.lists, self.items_by_list, self.parse_trap = lex_res, lex_res.lists, items_by_list, parse_trap
        self.extra_gates = [tuple(t for t in _IFS_WS_RE.split(e) if t) for e in config.gate_commands if e.strip()]
        self.vars: dict[str, list[tuple[str, ...]]] = {}
        seen_vars: dict[str, set[tuple[str, ...]]] = {}
        self._var_cache: dict[tuple[str, tuple[tuple[str, bool], ...]], str | None] = {}
        self._var_evals, self._inline_active, self.fnbody = 0, set(), {}
        for items in self.items_by_list:
            for it in items:
                if isinstance(it, SimpleCmd):
                    for a in list(it.assigns) + [w for w in it.words if "=" in w.raw and not w.raw.startswith("-")]:
                        vals = tuple([w.val for w in a.arr] if a.arr is not None else [t for t in _IFS_WS_RE.split(a.val.partition("=")[2]) if t])
                        if vals not in (s := seen_vars.setdefault((nm := split_var_name(a.raw)), set())):
                            s.add(vals)
                            self.vars.setdefault(nm, []).append(vals)
        self.trees = [self._build_tree(items, record_fn=True) for items in self.items_by_list]
        for idx, root in enumerate(self.trees):
            root.sub = idx in lex_res.subs
        self.file_scalars = self._collect_file_scalars()
        self.guard = self._compute_guarded()
        self.fn_guard: dict[str, set[str]] = {n: self._guarded_from([(b, True, False)]) for n, b in self.fnbody.items()}
        self.gatefn: set[str] = set()
        for _ in range(8):
            if not (newly := {n for n in sorted(self.fnbody) if n not in self.gatefn and self._gates(self.fnbody[n])}):
                break
            self.gatefn |= newly

    def _build_tree(self, items: list[Item], *, record_fn: bool = False) -> _Group:
        root = _Group("", "", 1, None, [[]], [""])
        frames: list[_BuildFrame] = [_BuildFrame(root)]

        def end_ao(top: _BuildFrame) -> None:
            if top.pipe:
                top.ao.append((top.op, top.neg, top.pipe))
            top.pipe, top.neg = [], False
            if top.ao:
                if top.bg:
                    top.ao[0] = ("&", top.ao[0][1], top.ao[0][2])
                top.grp.segs[-1].append(top.ao)
            top.ao, top.op, top.bg = [], "", False

        for it in items:
            top = frames[-1]
            if isinstance(it, SimpleCmd):
                top.pipe.append(it)
                top.cont = False
                continue
            m = it.mark
            if m in ("||", "&&"):
                if top.pipe:
                    top.ao.append((top.op, top.neg, top.pipe))
                top.pipe, top.neg, top.op, top.cont = [], False, m, True
            elif m in ("|", "|&"):
                top.cont = True
            elif m == "!":
                top.neg = True
            elif m == "coproc":
                top.bg = True
            elif m in OPENERS:
                frames.append(_BuildFrame(_Group(m, "", it.line, it.fn, [[]], [m], False, it.hdr_parts, it.hdr_subs, it.hdr_words)))
            elif m in CLOSERS:
                if len(frames) <= 1 or (OPENERS.get(top.grp.open_tok) != m and not (top.grp.open_tok in ("for", "select") and m == "}")):
                    raise ShellLimit("shell-unbalanced", it.line)
                end_ao(top)
                frames.pop()
                top.grp.close_tok = m
                if record_fn and top.grp.fn is not None:
                    self.fnbody[top.grp.fn[0]] = top.grp
                frames[-1].pipe.append(top.grp)
                frames[-1].cont = False
            elif m == "pat)":
                top.cont = False
                end_ao(top)
                top.grp.arm_pats[-1] = it.pats
            elif m in SEGMENTS or m in (";;", ";&", ";;&"):
                top.cont = False
                end_ao(top)
                if m in (";;", ";&", ";;&"):
                    top.grp.arm_terms[-1] = m
                top.grp.segs.append([])
                top.grp.kinds.append(m if m in SEGMENTS else "arm")
                top.grp.arm_pats.append(())
                top.grp.arm_terms.append("")
            elif m in (";", "&") or (m == "\n" and not top.cont):
                if m == "&": top.bg = True
                top.cont = False
                end_ao(top)
        end_ao(frames[0])
        return root

    def _collect_file_scalars(self) -> dict[str, str | None]:
        seen, tainted = {}, False
        for items in self.items_by_list:
            for it in items:
                if isinstance(it, SimpleCmd):
                    h = cmd_head(it)
                    tainted |= h in ("eval", "source", ".") or (h in ("declare", "local", "typeset") and any(not w.dyn and w.val.startswith("-") and "n" in w.val[1:] for w in it.words[1:]))
                    for nm in {pm.group(1) for w in it.words + it.assigns for pm in _ASSIGN_PARAM_RE.finditer(w.raw)} | self._cmd_mut_targets(it):
                        seen[nm] = None
                    if not it.words or h in ("local", "declare", "typeset", "export", "readonly"):
                        for a in (it.assigns if not it.words else [w for w in it.words[1:] if "=" in w.raw and not w.raw.startswith("-")]):
                            nm, val = eval_assign_word(a, {})
                            if nm:
                                seen[nm] = val if (val is not None and (nm not in seen or seen[nm] == val)) else None
                        if h in ("local", "declare", "typeset"):
                            for w in it.words[1:]:
                                if not w.dyn and not w.val.startswith("-") and "=" not in w.raw:
                                    seen[w.val] = None
                elif it.mark in ("for", "select") and it.hdr_words and not it.hdr_words[0][1]:
                    seen[it.hdr_words[0][0]] = None
        return {k: None for k in seen} if tainted else seen

    @staticmethod
    def _cmd_mut_targets(c: SimpleCmd) -> set[str]:
        uw = unwrap_cmd_words(c.words)
        if not uw:
            return set()
        if uw[0].raw == "((":
            return set(uw[0].aparts)
        h = uw[0].val.rsplit("/", 1)[-1] if not uw[0].dyn else ""
        if h == "let":
            return {nm for w in uw[1:] for nm in _IDENT_RE.findall(w.val if not w.dyn else w.raw)}
        if h == "unset":
            return set() if any(not w.dyn and w.val.startswith("-") and "f" in w.val[1:] for w in uw[1:]) else {split_var_name(w.val) for w in uw[1:] if not w.dyn and not w.val.startswith("-")}
        if h == "printf":
            return {split_var_name(uw[i + 1].val if uw[i].val == "-v" else uw[i].val[2:]) for i in range(1, len(uw)) if not uw[i].dyn and uw[i].val.startswith("-v") and (len(uw[i].val) > 2 or (i + 1 < len(uw) and not uw[i + 1].dyn))}
        if h in ("read", "mapfile", "readarray"):
            arg_ch, i, out = ("adinNptu" if h == "read" else "dnOsuCc"), 1, set()
            while i < len(uw) and not uw[i].dyn and uw[i].val.startswith("-") and len(uw[i].val) > 1:
                if uw[i].val == "--":
                    i += 1
                    break
                if h == "read" and uw[i].val[-1] == "a" and i + 1 < len(uw) and not uw[i + 1].dyn:
                    out.add(uw[i + 1].val)
                i += 2 if uw[i].val[-1] in arg_ch else 1
            pos = [split_var_name(w.val) for w in uw[i:] if not w.dyn and w.val]
            return (out | set(pos) or {"REPLY"}) if h == "read" else {pos[-1] if pos else "MAPFILE"}
        return set()

    def _gate(self, c: SimpleCmd) -> str | None:
        if not c.words:
            return None
        x, res = c.words[0], None
        if x.dyn:
            v = x.parts[0] if len(x.parts) == 1 and x.val == "\0" else None
            rest = [("\0", True) if y.dyn else (y.val, False) for y in c.words[1:]]
            if v and v in self.vars:
                key = (v, tuple(rest))
                if key in self._var_cache:
                    res = self._var_cache[key]
                else:
                    found = None
                    for vals in self.vars[v]:
                        self._var_evals += max(1, len(vals), len(rest))
                        if self._var_evals > VAR_EVAL_LIMIT:
                            raise ShellLimit("shell-expansion", c.line)
                        if (g := self._static_gate([(val, False) for val in vals] + rest)):
                            found = g
                            break
                    self._var_cache[key] = res = found
            if res is None and v and (STEMS & set(v.lower().split("_")) or v.lower() in TOOLS):
                res = "$" + v
            if res is None and (py := parse_python_cmd(rest))[0] == "mod" and py[1] in MODS:
                res = self._static_gate([("python", False), *rest])
            if res is None and "\0" in x.val and "/" in x.val and stem_gate(x.val):
                res = x.val.rsplit("/", 1)[-1]
        else:
            res = self._static_gate([(y.val, y.dyn) for y in c.words])
        if res is None and c.inline_subs:
            for lid in c.inline_subs:
                if 0 <= lid < len(self.trees) and lid not in self._inline_active:
                    self._inline_active.add(lid)
                    esc = self._escapes(self.trees[lid], 0, ignore_fn=True)
                    self._inline_active.discard(lid)
                    if esc:
                        return esc[0][0]
        return res

    def _static_gate(self, words: list[tuple[str, bool]]) -> str | None:
        cur = list(words)
        for _ in range(32):
            cur, _ = strip_wrappers(cur)
            if not cur or cur[0][1]:
                break
            b = cur[0][0].rsplit("/", 1)[-1]
            if cur[0][0] in (".", "source"):
                arg = cur[2][0] if len(cur) > 2 and cur[1] == ("--", False) else (cur[1][0] if len(cur) > 1 else "")
                return arg.rsplit("/", 1)[-1] if arg and stem_gate(arg) else None
            sub_tail = _skip_lead_opts(cur[1:], _TOOL_OPT_ARGS[b]) if b in _TOOL_OPT_ARGS else cur[1:]
            if sub_tail and not sub_tail[0][1] and (b, sub_tail[0][0]) in RUN2:
                if b in ("npm", "pnpm", "yarn", "bun") and sub_tail[0][0] == "run":
                    return f"{b} run {sub_tail[1][0]}" if len(sub_tail) > 1 and (STEMS & set(re.split(r"[-_.:]", sub_tail[1][0]))) else None
                cur = _skip_lead_opts(sub_tail[1:], _RUN2_OPT_ARGS)
                continue
            if b in ("npx", "bunx", "uvx"):
                cur = _skip_lead_opts(cur[1:], _TOOL_OPT_ARGS[b])
                continue
            break
        if not cur or cur[0][1]:
            return None
        w, b = [v for v, _ in cur], cur[0][0].rsplit("/", 1)[-1]
        if b in self.gatefn and "/" not in w[0]:
            return b
        for spec in self.extra_gates:
            if (w[0] == spec[0]) if "/" in spec[0] else (b == spec[0]):
                if len(spec) == 1 or tuple([a for a in w[1:] if not a.startswith(("-", "+")) and a != "\0"][: len(spec) - 1]) == spec[1:]:
                    return b if len(spec) == 1 else " ".join(spec)
        if b == "goodfence" and not ({"check", "lease-check", "hook"} & set(w[1:3])):
            return None
        if b in TOOLS:
            return b
        if b in SUB:
            for a, _ in (_skip_lead_opts(cur[1:], _TOOL_OPT_ARGS[b]) if b in _TOOL_OPT_ARGS else cur[1:]):
                if not (a.startswith(("-", "+")) or a == "\0"):
                    if a in SUB[b]:
                        return f"{b} {a}"
                    if b not in MULTI_SUB_TOOLS:
                        break
            return None
        if INTERP_RE.fullmatch(b):
            target: str | None = None
            if b in SHELLS:
                has_c, has_s, fp = parse_shell_cmd(cur[1:])
                target = None if (has_c or has_s or fp is None) else fp[0]
            elif b.startswith("python"):
                kind, target, rest = parse_python_cmd(cur[1:])
                if kind == "mod" and target in MODS:
                    inner = self._static_gate([(target, False), *rest])
                    return inner if target == "goodfence" else (inner or target)
                target = target if kind == "script" else None
            else:
                target = parse_other_interp(b, cur[1:])
            return target.rsplit("/", 1)[-1] if (target is not None and stem_gate(target if "/" in target else "./" + target)) else None
        return b if stem_gate(w[0]) else None

    def _gates(self, node: _Node) -> list[tuple[str, int]]:
        out, st = [], [node]
        while st:
            x = st.pop()
            if isinstance(x, SimpleCmd):
                if (g := self._gate(x)):
                    out.append((g, x.line))
            elif x.fn is None or x is node:
                st.extend(c for seg in x.segs for ao in seg for _, _, p in ao for c in p)
        return sorted(out, key=lambda pair: pair[1])

    @staticmethod
    def _eval_test_args(args: list[Word], env: dict[str, str | None], depth: int = 0) -> bool | None:
        if depth > 8 or not args:
            return False if not args else None
        if not args[0].dyn and args[0].val == "!" and len(args) >= 2:
            return None if (r := ShellAnalyzer._eval_test_args(args[1:], env, depth + 1)) is None else (not r)
        if len(args) == 1:
            return None if (v := resolve_static_word(args[0], env)) is None else bool(v)
        if len(args) == 2 and not args[0].dyn and args[0].val in ("-n", "-z"):
            return None if (v := resolve_static_word(args[1], env)) is None else (bool(v) if args[0].val == "-n" else not v)
        if len(args) == 3 and not args[1].dyn and (lv := resolve_static_word(args[0], env)) is not None and (rv := resolve_static_word(args[2], env)) is not None:
            op = args[1].val
            if op in ("=", "==", "!="):
                return (lv == rv) if op != "!=" else (lv != rv)
            if op in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge") and (li := parse_signed_dec_i64(lv)) is not None and (ri := parse_signed_dec_i64(rv)) is not None:
                return {"-eq": li == ri, "-ne": li != ri, "-lt": li < ri, "-le": li <= ri, "-gt": li > ri, "-ge": li >= ri}[op]
        return None

    @staticmethod
    def _eval_test_cmd(uw: list[Word], env: dict[str, str | None]) -> bool | None:
        return (None if (len(uw) < 2 or uw[-1].dyn or uw[-1].val != "]") else ShellAnalyzer._eval_test_args(uw[1:-1], env)) if uw[0].val.rsplit("/", 1)[-1] == "[" else ShellAnalyzer._eval_test_args(uw[1:], env)

    def _pipe_status(self, neg: bool, pipe: list[_Node], env: dict[str, str | None], prev: str = "U", in_trap: bool = False, depth: int = 0, memo: dict[tuple[str, str], str] | None = None) -> str:
        s = self._status(pipe[0], env, prev, in_trap, depth, memo) if len(pipe) == 1 else "U"
        return ("F" if s == "Z" else ("Z" if s == "F" else s)) if neg else s

    def _status(self, node: _Node, env: dict[str, str | None], prev: str = "U", in_trap: bool = False, depth: int = 0, memo: dict[tuple[str, str], str] | None = None, in_call: bool = False) -> str:
        if depth > (64 if in_trap else 8):
            return "U"
        memo = {} if memo is None else memo
        if isinstance(node, SimpleCmd):
            if not node.words:
                a = node.assigns[-1]
                return "U" if (a.subs or any(y.subs for y in a.arr or ())) else "C:" + split_var_name(a.raw)
            uw, is_exec = unwrap_status_words(node.words)
            if not uw or uw[0].dyn:
                return ("Z" if av != 0 else "F") if (uw and uw[0].raw == "((" and uw[0].arith and (av := eval_arith_i64(uw[0].arith[0], env)) is not None) else "U"
            b = uw[0].val.rsplit("/", 1)[-1]
            if b in ("true", ":", "echo", "printf"):
                return "Z!" if is_exec else "Z"
            if b == "false":
                return "N" if is_exec else "F"
            if b in ("test", "["):
                tv = self._eval_test_cmd(uw, env)
                return ("Z!" if is_exec else "Z") if tv is True else (("N" if is_exec else "F") if tv is False else "U")
            if b in ("exit", "return"):
                if in_trap and b == "return":
                    return "U"
                arg = exit_arg_word(uw)
                if arg is None or is_status_var_word(arg):
                    return "U" if (arg is None and in_trap and b == "exit") else ("Z!" if (prev == "Z" or prev.startswith("C:")) else ("N" if prev == "F" else "U"))
                cls = exit_class(arg, env)
                return "Z!" if cls == "zero" else ("N" if cls == "nonzero" else "U")
            if b != "let" and b in self.fnbody and "/" not in uw[0].val and not (in_trap and self.fnbody[b].open_tok == "("):
                ck = (b, prev)
                if ck not in memo:
                    memo[ck] = "U"
                    memo[ck] = self._status(self.fnbody[b], env, prev, in_trap, depth + 1 if in_trap else 0, memo, in_call=True)
                return memo[ck] if in_trap else memo[ck].rstrip("!")
            return "U"
        if in_trap:
            if node.open_tok == "(" or (node.fn is not None and not in_call):
                return "U"
            is_br, br_abort = node.open_tok in ("if", "case"), False
            for seg in self._reachable_segs(node, env):
                cur_p, lenv = prev, dict(env)
                for ao in seg:
                    items = self._eval_ao(ao, lenv)[1]
                    for p in items:
                        r = self._status(p[0], lenv, cur_p, True, depth + 1, memo) if len(p) == 1 else "U"
                        if r == "Z!" or (r == "N" and not is_br and len(items) == 1):
                            return r
                        br_abort |= r == "N"
                        cur_p = r
                        if len(p) == 1 and isinstance(p[0], SimpleCmd) and not p[0].words:
                            for a in p[0].assigns:
                                nm, val = eval_assign_word(a, lenv)
                                if nm:
                                    lenv[nm] = val
            return "N" if br_abort else "U"
        if node.open_tok not in ("{", "("):
            return "U"
        cur, lenv = prev, dict(env)
        for ao in node.segs[0]:
            s = "Z" if ao[0][0] == "&" else (self._pipe_status(ao[0][1], ao[0][2], lenv, cur, False, depth + 1, memo) if len(ao) == 1 else ("Z" if (ct := self._eval_ao(ao, lenv)[0]) is True else ("F" if ct is False else "U")))
            if s in ("N", "Z!"):
                return s
            cur = s
        return cur if node.segs[0] else "Z"

    def _trap_tree(self, act: str) -> _Group | None:
        if not (pr := self.parse_trap(act) if self.parse_trap is not None and act.strip(_ASCII_SH_WS) else None) or not pr[0]:
            return None
        try: return self._build_tree(pr[0][min(pr[1], len(pr[0]) - 1)], record_fn=False)
        except ShellLimit: return None

    def _trapped(self, act: str, env: dict[str, str | None]) -> str:
        if (root := self._trap_tree(act)) is None:
            return ""
        r = self._status(root, dict(env), "U", True, 0, {})
        return "zero" if r == "Z!" else ("abort" if r == "N" else "")

    @staticmethod
    def _is_uncond_term(ao: list[tuple[str, bool, list[_Node]]]) -> bool:
        if len(ao) != 1 or ao[0][0] == "&" or len(ao[0][2]) != 1 or not isinstance(ao[0][2][0], SimpleCmd):
            return False
        uw = unwrap_cmd_words(ao[0][2][0].words)
        return bool(uw) and not uw[0].dyn and ((b := uw[0].val.rsplit("/", 1)[-1]) in ("exit", "return") or (b == "exec" and bool(unwrap_status_words(uw)[0])))

    @staticmethod
    def _const_truth_pipe(neg: bool, pipe: list[_Node], env: dict[str, str | None]) -> bool | None:
        if len(pipe) != 1:
            return None
        node, t = pipe[0], None
        if isinstance(node, SimpleCmd):
            uw, _ = unwrap_status_words(node.words)
            if uw and uw[0].raw == "((" and uw[0].arith:
                t = (av != 0) if (av := eval_arith_i64(uw[0].arith[0], env)) is not None else None
            elif uw and not uw[0].dyn:
                h = uw[0].val.rsplit("/", 1)[-1]
                t = True if h in ("true", ":") else (False if h == "false" else (ShellAnalyzer._eval_test_cmd(uw, env) if h in ("test", "[") else None))
        elif node.open_tok in ("{", "(") and len(node.segs[0]) == 1:
            t = ShellAnalyzer._eval_ao(node.segs[0][0], env)[0]
        return (not t) if (t is not None and neg) else t

    @staticmethod
    def _eval_ao(ao: list[tuple[str, bool, list[_Node]]], env: dict[str, str | None] | None = None) -> tuple[bool | None, list[list[_Node]]]:
        cur, live, e = None, [], (env if env is not None else {})
        for idx, (op, neg, pipe) in enumerate(ao):
            if idx > 0 and ((op == "&&" and cur is False) or (op == "||" and cur is True)):
                continue
            live.append(pipe)
            tk = ShellAnalyzer._const_truth_pipe(neg, pipe, e)
            cur = tk if idx == 0 else ((tk if cur is True else (False if tk is False else None)) if op == "&&" else ((tk if cur is False else (True if tk is True else None)) if op == "||" else cur))
        return cur, live

    @staticmethod
    def _case_pat_match(subj: str, pat: tuple[str, bool, bool]) -> bool | None:
        pval, pdyn, pquoted = pat
        return None if pdyn else ((pval == subj) if (pquoted or not any(ch in pval for ch in "*?[(")) else (True if pval == "*" else None))

    @staticmethod
    def _reachable_segs(g: _Group, env: dict[str, str | None] | None = None) -> list[list[list[tuple[str, bool, list[_Node]]]]]:
        e = env if env is not None else {}
        if g.open_tok == "if":
            out, prior_true, i = [], False, 0
            while i < len(g.kinds):
                k, seg = g.kinds[i], g.segs[i]
                if k in ("if", "elif"):
                    has_then = i + 1 < len(g.kinds) and g.kinds[i + 1] == "then"
                    if not prior_true:
                        out.append(seg)
                        ct = ShellAnalyzer._eval_ao(seg[-1], e)[0] if seg else None
                        if has_then and ct is not False:
                            out.append(g.segs[i + 1])
                        prior_true = ct is True
                    i += 2 if has_then else 1
                else:
                    if k != "else" or not prior_true:
                        out.append(seg)
                    i += 1
            return out
        if g.open_tok in ("while", "until") and len(g.segs) >= 2 and ((g.open_tok == "while" and (ct := ShellAnalyzer._eval_ao(g.segs[0][-1], e)[0] if g.segs[0] else None) is False) or (g.open_tok == "until" and (ShellAnalyzer._eval_ao(g.segs[0][-1], e)[0] if g.segs[0] else None) is True)):
            return [g.segs[0]]
        if g.open_tok == "for" and len(g.hdr_words) == 2 and not g.hdr_words[1][1] and g.hdr_words[1][0] == "in":
            return []
        if g.open_tok == "case" and g.hdr_words and not g.hdr_words[0][1]:
            subj, out, fall = g.hdr_words[0][0], [], False
            for seg, pats, term in zip(g.segs, g.arm_pats, g.arm_terms):
                ms = [ShellAnalyzer._case_pat_match(subj, p) for p in pats] if pats else []
                hit = fall or not pats or any(m is True for m in ms)
                if hit or any(m is None for m in ms):
                    if seg or pats:
                        out.append(seg)
                    fall = term == ";&"
                    if hit and pats and term == ";;":
                        break
            return out
        return g.segs

    @staticmethod
    def _names(words: list[Word]) -> set[str]:
        return {n for x in words for n in (*x.parts, *x.aparts, *(z for y in x.arr or () for z in (*y.parts, *y.aparts)))}

    @staticmethod
    def _logs(c: SimpleCmd, infn: bool, sub: bool, piped: bool) -> bool:
        return cmd_head(c) in ("echo", "printf") and not (infn or sub or piped) and not any(
            op in (">", ">>", "&>", "&>>", ">|") and tgt not in ("/dev/null", "/dev/stderr", "/dev/stdout", "/dev/tty") for op, tgt in c.redir
        )

    def _guarded_from(self, seeds: list[tuple[_Group, bool, bool]]) -> set[str]:
        used, vis_subs, vis_fns, vis_traps, st = set(), set(), set(), set(), list(seeds)
        while st:
            g, infn, sub = st.pop()
            used.update(g.hdr_parts)
            for sid in g.hdr_subs:
                if 0 <= sid < len(self.trees) and sid not in vis_subs:
                    vis_subs.add(sid); st.append((self.trees[sid], False, True))
            for seg in self._reachable_segs(g):
                for ao in seg:
                    for p in self._eval_ao(ao)[1]:
                        for c in p:
                            if isinstance(c, _Group):
                                if c.fn is None: st.append((c, infn, sub))
                                continue
                            for sid in (z for w in c.words + c.assigns for z in (*w.subs, *(s for y in w.arr or () for s in y.subs))):
                                if 0 <= sid < len(self.trees) and sid not in vis_subs:
                                    vis_subs.add(sid); st.append((self.trees[sid], False, True))
                            head = cmd_head(c)
                            if head in self.fnbody and head not in vis_fns:
                                vis_fns.add(head); st.append((self.fnbody[head], True, sub))
                            if head == "trap":
                                tw = unwrap_cmd_words(c.words)
                                k = 2 if len(tw) > 2 and not tw[1].dyn and tw[1].val == "--" else 1
                                if k + 1 < len(tw) and not tw[k].dyn and (av := tw[k].val) not in ("-p", "-l", "", "-") and av not in vis_traps:
                                    vis_traps.add(av)
                                    if (tg := self._trap_tree(av)) is not None: st.append((tg, False, sub))
                            if head in (":", "true", "false") or self._logs(c, infn, sub, len(p) > 1): continue
                            if not c.words: used.update(n for a in c.assigns for n in self._names([a]) if n != split_var_name(a.raw))
                            elif head in ("local", "declare", "typeset", "readonly"):
                                used.update(self._names(c.assigns) | {n for x in c.words[1:] for n in self._names([x]) if n != (split_var_name(x.raw) if "=" in x.raw and not x.raw.startswith("-") else "")})
                            else: used.update(self._names(c.words + c.assigns))
                    if self._is_uncond_term(ao): break
        return used

    def _compute_guarded(self) -> set[str]:
        ref_subs = {s for toks in self.lists for t in toks if isinstance(t, Word) for s in (*t.subs, *(z for y in t.arr or () for z in y.subs))}
        return self._guarded_from([(r, False, r.sub) for idx, r in enumerate(self.trees) if not r.sub or idx not in ref_subs])

    def is_guarded(self, name: str, fn: str) -> bool:
        return name in self.guard or (bool(fn) and name in self.fn_guard.get(fn, ()))

    def _subgates(self, c: _Node, fn: str = "") -> list[tuple[str, int]]:
        if not isinstance(c, SimpleCmd) or c.words or not c.assigns:
            return []
        a = c.assigns[-1]
        name, _, val = a.val.partition("=")
        return self._escapes(self.trees[a.subs[0]], 0, ignore_fn=True) if (len(a.subs) == 1 and val == "\0" and not self.is_guarded(re.split(r"[\[+]", name, maxsplit=1)[0], fn) and a.subs[0] < len(self.trees)) else []

    def _escapes(self, node: _Node, depth: int = 0, ignore_fn: bool = False) -> list[tuple[str, int]]:
        if isinstance(node, SimpleCmd):
            return [(g, node.line)] if (g := self._gate(node)) else self._subgates(node)
        return [] if ((node.fn is not None and not ignore_fn) or depth > 8) else [
            g for kind, seg in zip(node.kinds, node.segs) if kind not in ("if", "while", "until", "elif") and seg
            for k, (_, neg, p) in enumerate(seg[-1]) if not neg and not any(o == "||" for o, _, _ in seg[-1][k + 1 :])
            for g in self._escapes(p[-1], depth + 1)
        ]

    def _fnflags(self, body: _Group) -> tuple[bool | None, bool | None]:
        if body.open_tok != "{":
            return None, None
        e = p = None
        for ao in body.segs[0]:
            if len(ao) == 1 and len(ao[0][2]) == 1 and isinstance((c := ao[0][2][0]), SimpleCmd):
                uw = unwrap_cmd_words(c.words)
                w = [x.val for x in uw]
                if w[:2] == ["local", "-"]:
                    return None, None
                if uw and not uw[0].dyn and w[0] in ("set", "shopt"):
                    e2, p2 = set_flags(w[1:]) if w[0] == "set" else shopt_flags(w[1:])
                    e, p = (e if e2 is None else e2), (p if p2 is None else p2)
        return e, p
