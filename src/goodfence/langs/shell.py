"""Bash/POSIX shell scanner entrypoint & sequential flow analyzer (rank 5)."""

from __future__ import annotations

from collections.abc import Callable
import re

from goodfence.langs._include_layers import (
    apply_arith_mut, count_shell_tokens, extract_shell_edges, extract_shell_functions,
    extract_shell_suppressions, join_envs, resolve_trap_word,
)
from goodfence.langs._script_common import (
    _ASCII_SH_WS, CLOSERS, OPENERS, SEGMENTS, SHELLS, BypassHit, Item, LexResult, Mark, Match,
    ParseLimit, ScriptFacts, SimpleCmd, ascii_upper, dialect_from_shebang, fmt_ao, fmt_node,
    parse_shell_cmd, set_flags, shopt_flags, strip_wrappers,
)
from goodfence.langs._shell_gate import (
    _ASSIGN_PARAM_RE, RULE_BYPASS, RULE_TRAP_WARN, ShellAnalyzer, _Group, _Node, _State, cmd_head,
    eval_assign_word, split_var_name, unwrap_cmd_words,
)
from goodfence.langs._shell_lex import ASSIGN_RE, MAX_DEPTH, MAX_JOBS, SEP, Lexer, Op, ShellLimit, Token, Word
from goodfence.script_config import ScriptConfig

RULE_PARSE_LIMIT = "goodfence-parse-limit"
_REDIR = frozenset({"<", ">", ">>", "<<", "<<-", "<<<", "<&", ">&", "<>", ">|", "&>", "&>>"})
_HERE_UNESC_RE = re.compile(r"\\([$`\\])")
_CRLF_BS_RE = re.compile(r"(\\*)(\r\n)")


def commands(toks: list[Token]) -> list[Item]:
    """Flatten one token list to SimpleCmd items and structural Marks."""
    out: list[Item] = []
    cur: SimpleCmd | None = None
    i, n, stack, pend = 0, len(toks), [], None

    def flush() -> None:
        nonlocal cur
        if cur is not None and (cur.words or cur.assigns):
            out.append(cur)
        cur = None

    def opened(tok: Token) -> Mark:
        nonlocal pend
        mk = Mark(tok.raw, tok.line, pend)
        out.append(mk)
        stack.append([tok.raw, OPENERS[tok.raw], pend, False])
        pend = None
        if len(stack) > MAX_DEPTH:
            raise ShellLimit("shell-nesting", tok.line)
        return mk

    while i < n:
        t = toks[i]
        if isinstance(t, Op) and (t.raw in SEP or t.raw in ("pat(", "pat)")):
            if t.raw == "(" and cur is not None and len(cur.words) == 1 and not cur.assigns and i + 1 < n and isinstance(toks[i + 1], Op) and toks[i + 1].raw == ")":
                pend, cur, i = (cur.words[0].raw, cur.line), None, i + 2
                continue
            if t.raw == "\n" and pend is not None and cur is None:
                i += 1
                continue
            flush()
            if t.raw == "(":
                opened(t)
            elif t.raw == ")":
                if not stack or stack[-1][1] != ")":
                    raise ShellLimit("shell-unbalanced", t.line)
                fn_info = stack.pop()[2]
                out.append(Mark(")", t.line, fn_info if isinstance(fn_info, tuple) else None))
            elif t.raw == "pat(":
                pats, i = [], i + 1
                while i < n and toks[i].raw != "pat)" and not (isinstance(toks[i], Word) and toks[i].res and toks[i].raw == "esac"):
                    if isinstance(toks[i], Word):
                        pw = toks[i]
                        assert isinstance(pw, Word)
                        pats.append((pw.val, pw.dyn or ("(" in pw.raw and not pw.quoted), pw.quoted))
                    i += 1
                if i < n and toks[i].raw == "pat)":
                    out.append(Mark("pat)", toks[i].line, pats=tuple(pats)))
                    i += 1
                continue
            else:
                out.append(Mark(t.raw, t.line))
            i += 1
            continue
        if isinstance(t, Op) and t.raw in _REDIR:
            x = toks[i + 1] if i + 1 < n else None
            if cur is None:
                cur = SimpleCmd(t.line, fns=[s[2][0] for s in stack if isinstance(s[2], tuple)])
            if isinstance(x, Word):
                if t.raw in ("<<", "<<-"):
                    cur.here.append(x)
                else:
                    cur.redir.append((t.raw, x.val))
                    if t.raw == "<<<" and not x.dyn and x.val:
                        cur.here.append(Word(x.line, x.raw, x.val, here=(x.val + "\n", x.line, True, None)))
            i += 2
            continue
        if cur is not None and not cur.words and not cur.assigns and isinstance(t, Word) and t.res:
            cur = None
        if cur is None and isinstance(t, Word) and t.res:
            if t.raw == "function":
                if i + 1 < n:
                    pend, i = (toks[i + 1].raw, t.line), i + 2
                    if i + 1 < n and isinstance(toks[i], Op) and toks[i].raw == "(" and isinstance(toks[i + 1], Op) and toks[i + 1].raw == ")":
                        i += 2
                else:
                    i += 1
                continue
            if t.raw == "{" and stack and stack[-1][0] in ("for", "select") and not stack[-1][3]:
                stack[-1][1], stack[-1][3], i = "}", True, i + 1
                out.append(Mark("do", t.line))
                continue
            if t.raw in OPENERS:
                mk, i = opened(t), i + 1
                if t.raw in ("for", "select", "case"):
                    hp, hs, hw = [], [], []
                    while i < n and isinstance(toks[i], Word) and not (toks[i].res and toks[i].raw in ("do", "{")):
                        w_hdr = toks[i]
                        assert isinstance(w_hdr, Word)
                        hp.extend(w_hdr.parts)
                        hp.extend(w_hdr.aparts)
                        hs.extend(w_hdr.subs)
                        hw.append((w_hdr.val, w_hdr.dyn))
                        i += 1
                    mk.hdr_parts, mk.hdr_subs, mk.hdr_words = tuple(hp), tuple(hs), tuple(hw)
                continue
            if t.raw in CLOSERS:
                if not stack or stack[-1][1] != t.raw:
                    raise ShellLimit("shell-unbalanced", t.line)
                fn_info = stack.pop()[2]
                out.append(Mark(t.raw, t.line, fn_info if isinstance(fn_info, tuple) else None))
                i += 1
                while i < n and isinstance(toks[i], Op) and toks[i].raw in _REDIR:
                    i += 2
                continue
            if t.raw in SEGMENTS or t.raw in ("!", "time", "coproc"):
                if t.raw == "do" and stack and stack[-1][0] in ("for", "select"):
                    stack[-1][3] = True
                out.append(Mark(t.raw, t.line))
                i += 1
                if t.raw == "time":
                    while i < n and isinstance(toks[i], Word) and not toks[i].dyn and not toks[i].quoted and toks[i].raw in ("-p", "--"):
                        done_opt, i = toks[i].raw == "--", i + 1
                        if done_opt:
                            break
                elif t.raw == "coproc" and i + 1 < n and isinstance(toks[i], Word) and not toks[i].res and ((isinstance(toks[i + 1], Word) and toks[i + 1].res and toks[i + 1].raw in OPENERS) or (isinstance(toks[i + 1], Op) and toks[i + 1].raw == "(")):
                    i += 1
                continue
        if isinstance(t, Word):
            if cur is None:
                cur = SimpleCmd(t.line, fns=[s[2][0] for s in stack if isinstance(s[2], tuple)])
                if pend is not None and t.raw not in ("((", "[["):
                    pend = None
            (cur.assigns if (not cur.words and ASSIGN_RE.match(t.raw)) else cur.words).append(t)
        i += 1
    flush()
    return out


def dialect(src: str) -> str:
    return dialect_from_shebang(src)


def _shell_stdin(cmd: SimpleCmd) -> bool:
    rem, _ = strip_wrappers([(x.val, x.dyn) for x in cmd.words])
    if not rem or rem[0][1] or rem[0][0].rsplit("/", 1)[-1] not in SHELLS:
        return False
    has_c, has_s, fp = parse_shell_cmd(rem[1:])
    return not has_c and (has_s or fp is None)


def _resolve_bt_word(w: Word, bt_map: dict[int, int]) -> None:
    if w.subs:
        w.subs = [bt_map[-1 - s] if s < 0 and (-1 - s) in bt_map else s for s in w.subs]
    for y in w.arr or ():
        _resolve_bt_word(y, bt_map)


def lex(src: str, posix: bool = False) -> LexResult:
    """Iteratively lex source plus backtick, heredoc, here-string, and static sh -c/eval jobs."""
    names, subs, amb, steps, maxd, here_next, bt_next, in_next, top_count = set(), set(), False, 0, 0, 0, 0, 0, 0
    lists, items_all, comments, shell_here_ids = [], [], [], set()
    bt_map: dict[int, int] = {}
    in_map: dict[int, int] = {}
    jobs: list[tuple[str, int, str, int, int | None, int | None, int | None]] = [(src, 1, "CMD", 0, None, None, None)]
    k = 0
    while k < len(jobs):
        text, line, mode, depth, hid, bid, iid = jobs[k]
        if k > MAX_JOBS:
            raise ShellLimit("shell-job-limit", line)
        k += 1
        if mode == "HD" and hid is not None and hid in shell_here_ids:
            continue
        list_offset = len(lists)
        lx = Lexer(text, line, mode, depth, posix, list_offset, here_next, bt_next).run()
        here_next, bt_next = lx.here_next, lx.bt_next
        if k == 1:
            top_count = len(lx.lists)
        lists.extend(lx.lists)
        subs |= lx.sublists
        if lx.lists:
            top_id = list_offset + len(lx.lists) - 1
            if bid is not None:
                bt_map[bid] = top_id
                subs.add(top_id)
            if iid is not None:
                in_map[iid] = top_id
        amb, names, steps, maxd = amb | lx.ambiguous, names | lx.anames, steps + lx.steps, max(maxd, lx.maxd)
        if mode == "CMD" and depth == 0:
            comments.extend(lx.comments)
        for toks in lx.lists:
            its = commands(toks)
            for it in its:
                if not isinstance(it, SimpleCmd):
                    continue
                for h in it.here:
                    if h.here is not None and _shell_stdin(it):
                        htext, hline, hquoted, h_id = h.here
                        if h_id is not None:
                            shell_here_ids.add(h_id)
                        in_id, in_next = in_next, in_next + 1
                        it.inline_subs = [*(it.inline_subs or ()), -1 - in_id]
                        jobs.append((htext if hquoted else _HERE_UNESC_RE.sub(r"\1", htext), hline, "CMD", depth + 1, None, None, in_id))
                rem, _ = strip_wrappers([(x.val, x.dyn) for x in it.words])
                if rem and not rem[0][1]:
                    base = rem[0][0].rsplit("/", 1)[-1]
                    code_s: str | None = None
                    if base in SHELLS:
                        has_c, _, fp = parse_shell_cmd(rem[1:])
                        code_s = fp[0] if (has_c and fp is not None and not fp[1] and fp[0]) else None
                    elif rem[0][0] == "eval" and len(rem) > 1:
                        ev = rem[2:] if rem[1] == ("--", False) else rem[1:]
                        code_s = " ".join(v for v, _ in ev) if (ev and not any(d for _, d in ev)) else None
                    if code_s is not None:
                        in_id, in_next = in_next, in_next + 1
                        it.inline_subs = [*(it.inline_subs or ()), -1 - in_id]
                        jobs.append((code_s, it.line, "CMD", depth + 1, None, None, in_id))
            items_all.append(its)
        jobs.extend((*j, None) for j in lx.jobs)
    if bt_map or in_map:
        for toks in lists:
            for tok in toks:
                if isinstance(tok, Word):
                    _resolve_bt_word(tok, bt_map)
        for its in items_all:
            for it in its:
                if isinstance(it, SimpleCmd):
                    for w in it.words + it.assigns:
                        _resolve_bt_word(w, bt_map)
                    if it.inline_subs:
                        it.inline_subs = [in_map[-1 - s] for s in it.inline_subs if (-1 - s) in in_map]
                elif it.hdr_subs:
                    it.hdr_subs = tuple(bt_map[-1 - s] if s < 0 and (-1 - s) in bt_map else s for s in it.hdr_subs)
    return LexResult(lists, comments, steps, len(jobs), maxd, names, subs, amb, top_count, items_all)


def _decode_source(source: bytes) -> tuple[str | None, int]:
    if source.startswith((b"\xff\xfe", b"\xfe\xff")):
        return None, 1
    if source.startswith(b"\xef\xbb\xbf"):
        source = source[3:]
    if (nul := source.find(b"\x00")) >= 0:
        return None, source.count(b"\n", 0, nul) + 1
    raw = source.decode("utf-8", errors="replace")
    text = _CRLF_BS_RE.sub(lambda m: m.group(0) if len(m.group(1)) % 2 else m.group(1) + "\n", raw)
    return text, text.count("\n") + (0 if text.endswith("\n") or not text else 1)


class _ShellFlow(ShellAnalyzer):
    """Sequential scalar-env, errexit/ERR-trap, dead-code & clobber walker (A3/A5/A6/A7)."""

    def __init__(self, lex_res: LexResult, items_by_list: list[list[Item]], src: str, config: ScriptConfig) -> None:
        super().__init__(lex_res, items_by_list, src, config, parse_trap=_parse_trap_action)
        self.fn_writes: dict[str, tuple[set[str], bool]] = {}
        for n, b in self.fnbody.items():
            self.fn_writes[n] = self._written_vars(b)
        for _ in range(8):
            changed = False
            for name, body in self.fnbody.items():
                ws, taint = self.fn_writes[name]
                for callee in self._direct_calls(body):
                    if callee in self.fn_writes:
                        cw, ct = self.fn_writes[callee]
                        if (ct and not taint) or not cw.issubset(ws):
                            ws, taint, changed = ws | cw, taint or ct, True
                self.fn_writes[name] = (ws, taint)
            if not changed:
                break

    def _direct_calls(self, node: _Node) -> set[str]:
        out, st = set(), [node]
        while st:
            x = st.pop()
            if isinstance(x, SimpleCmd):
                if (h := cmd_head(x)) in self.fnbody:
                    out.add(h)
            elif x.fn is None or x is node:
                st.extend(c for seg in x.segs for ao in seg for _, _, p in ao for c in p)
        return out

    def _written_vars(self, node: _Node) -> tuple[set[str], bool]:
        ws, taint, st = set(), False, [node]
        while st:
            x = st.pop()
            if isinstance(x, SimpleCmd):
                h = cmd_head(x)
                taint |= h in ("eval", "source", ".") or (h in ("declare", "local", "typeset") and any(not w.dyn and w.val.startswith("-") and "n" in w.val[1:] for w in x.words[1:]))
                ws.update(pm.group(1) for w in x.words + x.assigns for pm in _ASSIGN_PARAM_RE.finditer(w.raw))
                ws.update(self._cmd_mut_targets(x))
                if not x.words:
                    ws.update(split_var_name(a.raw) for a in x.assigns)
                elif h in ("local", "declare", "typeset", "export", "readonly"):
                    ws.update(split_var_name(w.raw) for w in x.words[1:] if not w.dyn and not w.val.startswith("-"))
                elif h in self.fn_writes:
                    ws.update(self.fn_writes[h][0])
                    taint |= self.fn_writes[h][1]
            elif x.fn is None or x is node:
                if x.open_tok in ("for", "select") and x.hdr_words and not x.hdr_words[0][1]:
                    ws.add(x.hdr_words[0][0])
                st.extend(c for seg in x.segs for ao in seg for _, _, p in ao for c in p)
        return ws, taint

    def _update_env_cmd(self, c: SimpleCmd, env: dict[str, str | None]) -> None:
        for w in c.words + c.assigns:
            for pm in _ASSIGN_PARAM_RE.finditer(w.raw):
                env[pm.group(1)] = None
        if not c.words:
            for a in c.assigns:
                nm, val = eval_assign_word(a, env)
                if nm:
                    env[nm] = val
            return
        uw = unwrap_cmd_words(c.words)
        if not uw:
            return
        if uw[0].raw == "((":
            if uw[0].arith:
                apply_arith_mut(uw[0].arith[0], env)
            else:
                for nm in uw[0].aparts:
                    env[nm] = None
            return
        if uw[0].dyn:
            return
        h = uw[0].val.rsplit("/", 1)[-1]
        if h in ("eval", "source", "."):
            for k in list(env):
                env[k] = None
        elif h == "let":
            for w in uw[1:]:
                if not w.dyn:
                    apply_arith_mut(w.val, env)
                else:
                    for nm in self._cmd_mut_targets(c):
                        env[nm] = None
        elif h in ("declare", "local", "typeset", "export", "readonly"):
            if h != "export" and any(not w.dyn and w.val.startswith("-") and "n" in w.val[1:] for w in uw[1:]):
                for k in list(env):
                    env[k] = None
                return
            for w in uw[1:]:
                if w.raw.startswith("-"):
                    continue
                if "=" in w.raw:
                    nm, val = eval_assign_word(w, env)
                    if nm:
                        env[nm] = val
                elif h in ("declare", "local", "typeset") and not w.dyn:
                    env[w.val] = None
        elif h in ("read", "printf", "mapfile", "readarray", "unset"):
            for nm in self._cmd_mut_targets(c):
                env[nm] = None
        elif h in self.fn_writes and "/" not in uw[0].val:
            ws, taint = self.fn_writes[h]
            for k in (list(env) if taint else ws):
                env[k] = None

    def hits(self) -> tuple[BypassHit, ...]:
        raw: list[tuple[str, str | None, int, str, str, str]] = []
        seen: list[str] = []
        for root in self.trees:
            self._walk(root, _State(e=self.shebang_e and not root.sub), {}, {}, raw, "", root.sub, 0, seen)
        first_gate = seen[0] if seen else None
        resolved = [BypassHit(ln, k, first_gate if g is None else g, fn, s, r) for k, g, ln, fn, s, r in raw if (first_gate if g is None else g) is not None]
        return tuple(sorted(set(resolved), key=lambda h: (h.line, h.rule, h.kind, h.gate, h.enclosing_function, h.statement)))

    def _walk_seg(
        self, seg: list[list[tuple[str, bool, list[_Node]]]], cond: bool, st: _State, env: dict[str, str | None],
        cap: dict[str, tuple[str, int]], out: list[tuple[str, str | None, int, str, str, str]],
        fn: str, sub: bool, depth: int, seen: list[str],
    ) -> bool:
        pend: tuple[str, int, tuple[int, str] | None, bool] | None = None
        last_status, last_idx, terminated = "U", len(seg) - 1, False
        for idx, ao in enumerate(seg):
            bg = ao[0][0] == "&"
            simple: _Node | None = ao[0][2][0] if len(ao) == 1 and len(ao[0][2]) == 1 else None
            if isinstance(simple, _Group) and simple.fn is not None:
                self._walk(simple, _State(st.e, st.e_set, st.off, st.poff, False, None), dict(self.file_scalars), {}, out, simple.fn[0], sub, depth + 1, seen)
                continue
            simple_cmd = simple if isinstance(simple, SimpleCmd) else None
            uw = unwrap_cmd_words(simple_cmd.words) if simple_cmd is not None else []
            w = [x.val for x in uw]
            if cap and simple_cmd is not None:
                self._check_cap_clobber(simple_cmd, cap, out, fn, sub)
            if pend is not None:
                for c in (c for _, _, p in ao for c in p):
                    if isinstance(c, _Group):
                        if self._reads_status_first(c):
                            pend = None
                            break
                    elif any(x.status for x in c.words + c.assigns):
                        if cmd_head(c) in (":", "true", "false") or self._logs(c, bool(fn), sub, False):
                            continue
                        if not c.words:
                            vnm = split_var_name(c.assigns[-1].raw)
                            if not self.is_guarded(vnm, fn):
                                continue
                            cap[vnm] = (pend[0], pend[1])
                        pend = None
                        break
            if pend is not None:
                s_ = "Z" if bg else (self._pipe_status(ao[0][1], ao[0][2], env, last_status) if len(ao) == 1 else "U")
                if s_ == "Z!":
                    assert simple is not None
                    out.append(("exit-0", pend[0], simple.line, fn, fmt_node(simple), RULE_BYPASS))
                    pend = None
                elif s_ == "N":
                    pend = None
                elif w[:1] in (["set"], ["shopt"]) or s_ == "Z" or s_.startswith("C:") or (w and w[0] == "trap"):
                    if s_ == "Z" and w and w[0] in ("true", ":") and idx == last_idx:
                        assert simple is not None
                        out.append(("exit-0", pend[0], simple.line, fn, fmt_node(simple), RULE_BYPASS))
                        pend = None
                    else:
                        pend = (pend[0], pend[1], pend[2], True)
                else:
                    if pend[2] is not None:
                        out.append(("set+e", pend[0], pend[2][0], fn, pend[2][1], RULE_BYPASS))
                    pend = None
            if not bg and simple_cmd is not None and uw and not uw[0].dyn and w[0] in ("set", "shopt"):
                self._apply_flags(st, *(set_flags(w[1:]) if w[0] == "set" else shopt_flags(w[1:])), simple_cmd.line, fmt_node(simple_cmd))
                last_status = "Z"
                continue
            if not bg and simple_cmd is not None and w and w[0] in self.fnbody and "/" not in w[0]:
                self._apply_flags(st, *self._fnflags(self.fnbody[w[0]]), simple_cmd.line, fmt_node(simple_cmd))
            if not bg and simple_cmd is not None and len(w) >= 3 and w[0] == "trap" and not uw[0].dyn:
                self._trap(simple_cmd, st, env, out, simple_cmd.line, fn, fmt_node(simple_cmd))
            left, ao_stmt, stage_envs = [], None, []
            for s_idx, (op, neg, p) in enumerate(ao):
                s_env = env if (s_idx == 0 and not bg) else dict(env)
                if op == "||" and left:
                    s = self._pipe_status(neg, p, s_env, prev="F")
                    dead = s.startswith("C:") and not self.is_guarded(s[2:], fn)
                    if s in ("Z", "Z!") or dead:
                        ao_stmt = ao_stmt or fmt_ao(ao)
                        out.extend((("or-unread" if dead else "or-noop"), g[0], p[0].line, fn, ao_stmt, RULE_BYPASS) for g in left)
                        left = []
                    elif s == "N" or s.startswith("C:"):
                        if s.startswith("C:"):
                            cap[s[2:]] = left[-1]
                        left = []
                here = [g for c in p for g in self._gates(c) + self._subgates(c, fn)]
                seen.extend(g[0] for g in here)
                left.extend(here)
                if here and st.clr is not None and not st.e_set:
                    out.append(("trap", here[0][0], st.clr[0], fn, st.clr[1], RULE_BYPASS))
                    st.clr = None
                if st.poff is not None and len(p) > 1 and (inner := [g for c in p[:-1] for g in self._gates(c)]):
                    out.append(("set+pipefail", inner[0][0], st.poff[0], fn, st.poff[1], RULE_BYPASS))
                for c in p:
                    if isinstance(c, _Group):
                        if not bg and len(p) == 1 and c.open_tok != "(":
                            terminated |= self._walk(c, st, s_env, cap, out, fn, sub, depth + 1, seen) and len(ao) == 1
                        else:
                            self._walk(c, st.copy(), dict(s_env), dict(cap), out, fn, sub or bg, depth + 1, seen)
                    else:
                        if cap and s_idx > 0:
                            self._consume_cap_reads(c, cap, fn, sub, len(p) > 1)
                        if not bg and len(p) == 1:
                            self._update_env_cmd(c, s_env)
                if s_idx > 0:
                    stage_envs.append(s_env)
            if stage_envs and not bg:
                env.clear()
                env.update(join_envs([dict(env), *stage_envs]))
            last_status = "Z" if bg else (self._pipe_status(ao[0][1], ao[0][2], env, last_status) if len(ao) == 1 else ("Z" if (ct := self._eval_ao(ao, env)[0]) is True else ("F" if ct is False else "U")))
            if (bg or not st.e_set) and not cond and not ao[-1][1]:
                esc = [] if any(o == "||" for o, _, _ in ao[1:]) else [g for _, n, p in ao if not n for g in self._escapes(p[-1])]
                if esc:
                    pend = (esc[-1][0], esc[-1][1], st.off, False)
                    if not bg:
                        last_status = "U"
            if self._is_uncond_term(ao) or terminated:
                terminated = True
                break
        if pend is not None and pend[2] is not None and pend[3]:
            out.append(("set+e", pend[0], pend[2][0], fn, pend[2][1], RULE_BYPASS))
        return terminated

    def _consume_cap_reads(self, c: SimpleCmd, cap: dict[str, tuple[str, int]], fn: str, sub: bool, piped: bool) -> None:
        if cmd_head(c) in (":", "true", "false") or self._logs(c, bool(fn), sub, piped):
            return
        if not c.words:
            for a in c.assigns:
                lhs = split_var_name(a.raw)
                for nm in self._names([a]):
                    if nm != lhs:
                        cap.pop(nm, None)
            return
        for nm in self._names(c.words + c.assigns):
            cap.pop(nm, None)

    def _check_cap_clobber(self, c: SimpleCmd, cap: dict[str, tuple[str, int]], out: list[tuple[str, str | None, int, str, str, str]], fn: str, sub: bool) -> None:
        self._consume_cap_reads(c, cap, fn, sub, False)
        if not c.words:
            for a in c.assigns:
                nm = split_var_name(a.raw)
                if nm in cap and nm not in self._names([a]):
                    out.append(("or-unread", cap.pop(nm)[0], c.line, fn, fmt_node(c), RULE_BYPASS))
        elif cmd_head(c) == "unset":
            for nm in self._cmd_mut_targets(c):
                if nm in cap:
                    out.append(("or-unread", cap.pop(nm)[0], c.line, fn, fmt_node(c), RULE_BYPASS))

    def _walk(
        self, node: _Group, st: _State, env: dict[str, str | None], cap: dict[str, tuple[str, int]],
        out: list[tuple[str, str | None, int, str, str, str]], fn: str, sub: bool, depth: int, seen: list[str],
    ) -> bool:
        if depth > 64:
            raise ShellLimit("shell-nesting", node.line)
        if node.open_tok == "if":
            b_envs, cur_env, prior_true, i = [], dict(env), False, 0
            while i < len(node.kinds):
                k, seg = node.kinds[i], node.segs[i]
                if k in ("if", "elif"):
                    has_then = i + 1 < len(node.kinds) and node.kinds[i + 1] == "then"
                    if not prior_true:
                        self._walk_seg(seg, True, st, cur_env, cap, out, fn, sub, depth, seen)
                        ct = self._eval_ao(seg[-1], cur_env)[0] if seg else None
                        if has_then and ct is not False:
                            t_env = dict(cur_env)
                            if not self._walk_seg(node.segs[i + 1], False, st.copy(), t_env, dict(cap), out, fn, sub, depth, seen):
                                b_envs.append(t_env)
                        prior_true = ct is True
                    i += 2 if has_then else 1
                else:
                    if k != "else" or not prior_true:
                        e_env = dict(cur_env)
                        if not self._walk_seg(seg, False, st.copy(), e_env, dict(cap), out, fn, sub, depth, seen):
                            b_envs.append(e_env)
                        prior_true = True
                    i += 1
            if not prior_true:
                b_envs.append(cur_env)
            if not b_envs:
                return True
            env.clear()
            env.update(join_envs(b_envs))
            return False
        if node.open_tok == "case":
            for nm in node.hdr_parts:
                cap.pop(nm, None)
            b_envs = []
            for seg in self._reachable_segs(node, env):
                c_env = dict(env)
                if not self._walk_seg(seg, False, st.copy(), c_env, dict(cap), out, fn, sub, depth, seen):
                    b_envs.append(c_env)
            if not any(any(p == ("*", False, False) for p in ps) for ps in node.arm_pats):
                b_envs.append(dict(env))
            if b_envs:
                env.clear()
                env.update(join_envs(b_envs))
            return False
        if node.open_tok in ("while", "until", "for", "select"):
            rsegs = self._reachable_segs(node, env)
            if not rsegs or (node.open_tok in ("while", "until") and len(rsegs) == 1 and len(node.segs) >= 2):
                for seg in rsegs:
                    self._walk_seg(seg, True, st, env, cap, out, fn, sub, depth, seen)
                return False
            ws, taint = self._written_vars(node)
            for k in (list(env) if taint else ws):
                env[k] = None
            for kind, seg in zip(node.kinds, node.segs):
                self._walk_seg(seg, kind in ("while", "until"), st, dict(env), dict(cap), out, fn, sub, depth, seen)
            for k in (list(env) if taint else ws):
                env[k] = None
            return False
        return any(self._walk_seg(seg, kind in ("if", "while", "until", "elif"), st, env, cap, out, fn, sub, depth, seen) for kind, seg in zip(node.kinds, node.segs))

    @staticmethod
    def _apply_flags(st: _State, e: bool | None, p: bool | None, line: int, stmt: str) -> None:
        if e is not None:
            st.e, st.e_set, st.off = e, e, None if e else (line, stmt)
        if p is not None:
            st.poff = None if p else (line, stmt)

    def _trap(self, cmd: SimpleCmd, st: _State, env: dict[str, str | None], out: list[tuple[str, str | None, int, str, str, str]], line: int, fn: str, stmt: str) -> None:
        words = unwrap_cmd_words(cmd.words)
        k = 2 if len(words) > 1 and not words[1].dyn and words[1].val == "--" else 1
        if k + 1 >= len(words) or (not words[k].dyn and words[k].val in ("-p", "-l")):
            return
        sig = {ascii_upper(x.val).removeprefix("SIG") for x in words[k + 1 :] if not x.dyn}
        resolved = resolve_trap_word(words[k], env) if words[k].dyn else words[k].val
        if resolved is None:
            if "ERR" in sig:
                st.err, st.clr = False, None
            return
        act = resolved.strip(_ASCII_SH_WS)
        kind = "" if act in ("", "-") else self._trapped(act, self.file_scalars)
        if (sig & {"EXIT", "0", "ERR"}) and kind == "zero":
            out.append(("trap", None, line, fn, stmt, RULE_BYPASS))
        elif "ERR" in sig:
            if act in ("", ":", "true", "-"):
                if st.err and not st.e_set:
                    st.clr = (line, stmt)
                elif act != "-":
                    out.append(("trap", None, line, fn, stmt, RULE_TRAP_WARN))
                st.err = False
            elif kind == "abort":
                st.err, st.clr = True, None
            else:
                if st.err and not st.e_set:
                    st.clr = (line, stmt)
                st.err = False

    @staticmethod
    def _reads_status_first(g: _Group) -> bool:
        return bool(g.segs and g.segs[0]) and any(x.status for _, _, p in g.segs[0][0] for c in p if isinstance(c, SimpleCmd) for x in c.words + c.assigns)


def _parse_trap_action(act: str) -> tuple[list[list[Item]], int] | None:
    try:
        res = lex(act, posix=False)
        return (res.items, max(0, res.top_count - 1))
    except ShellLimit:
        return None


def _scan_single(text: str, path: str, config: ScriptConfig, lookup: Callable[[str], Match], posix: bool, line_count: int) -> tuple[LexResult, ScriptFacts]:
    lex_res = lex(text, posix=posix)
    return lex_res, ScriptFacts(
        functions=extract_shell_functions(lex_res.items),
        suppressions=extract_shell_suppressions(lex_res),
        bypasses=_ShellFlow(lex_res, lex_res.items, text, config).hits(),
        edges=extract_shell_edges(lex_res.items, path, config, lookup),
        limit=None, line_count=line_count, token_count=count_shell_tokens(lex_res),
    )


def _merge_facts(primary: ScriptFacts, secondary: ScriptFacts) -> ScriptFacts:
    return ScriptFacts(
        functions=primary.functions,
        suppressions=tuple(sorted(set(primary.suppressions) | set(secondary.suppressions), key=lambda h: (h.line, h.kind, h.lint, h.target))),
        bypasses=tuple(sorted(set(primary.bypasses) | set(secondary.bypasses), key=lambda h: (h.line, h.rule, h.kind, h.gate, h.enclosing_function, h.statement))),
        edges=tuple(sorted(set(primary.edges) | set(secondary.edges), key=lambda e: (e.line, e.raw, e.kind, e.status, e.target or ""))),
        limit=None, line_count=primary.line_count, token_count=primary.token_count,
    )


def _scan_prefix(text: str, upto_line: int, path: str, config: ScriptConfig, lookup: Callable[[str], Match], posix: bool, line_count: int) -> ScriptFacts | None:
    if upto_line <= 1:
        return None
    try:
        return _scan_single("\n".join(text.split("\n")[: upto_line - 1]) + "\n", path, config, lookup, posix, line_count)[1]
    except ShellLimit:
        return None


def scan(source: bytes, path: str, config: ScriptConfig, lookup: Callable[[str], Match]) -> ScriptFacts:
    """Scan a Bash/POSIX shell script without touching the filesystem."""
    text, line_count = _decode_source(source)
    if text is None:
        return ScriptFacts(limit=ParseLimit(cause="shell-encoding", line=line_count, rule=RULE_PARSE_LIMIT))
    d = dialect(text)
    if d == "bash":
        try:
            return _scan_single(text, path, config, lookup, False, line_count)[1]
        except ShellLimit as exc:
            return ScriptFacts(limit=ParseLimit(cause=exc.cause, line=exc.line, rule=RULE_PARSE_LIMIT), line_count=line_count)
    first_posix = d == "sh"
    try:
        lex_res, primary = _scan_single(text, path, config, lookup, first_posix, line_count)
    except ShellLimit as exc1:
        try:
            _, fallback = _scan_single(text, path, config, lookup, not first_posix, line_count)
        except ShellLimit as exc2:
            err = exc1 if first_posix else exc2
            return ScriptFacts(limit=ParseLimit(cause=err.cause, line=err.line, rule=RULE_PARSE_LIMIT), line_count=line_count)
        pref = _scan_prefix(text, exc1.line, path, config, lookup, first_posix, line_count)
        return _merge_facts(fallback, pref) if pref is not None else fallback
    if not lex_res.ambiguous:
        return primary
    try:
        _, secondary = _scan_single(text, path, config, lookup, not first_posix, line_count)
    except ShellLimit as exc2:
        pref = _scan_prefix(text, exc2.line, path, config, lookup, not first_posix, line_count)
        return _merge_facts(primary, pref) if pref is not None else primary
    return _merge_facts(primary, secondary)
