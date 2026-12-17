"""Non-recursive Bash/POSIX shell lexer for v0.13.0 Shard A (rank 1, stdlib-only)."""

from __future__ import annotations

from dataclasses import dataclass, field
import re

MAX_DEPTH, MAX_JOBS = 64, 4096
BREAK = frozenset(" \t\n;&|()<>")
CMDPOS_WORDS = frozenset({"if", "then", "else", "elif", "do", "while", "until", "!", "time", "{", "coproc"})
RES_WORDS = CMDPOS_WORDS | frozenset({"fi", "done", "esac", "}", "function", "for", "select", "case", "[["})
OPS = (
    "<<<", "&>>", ";;&", "<<-", "||", "&&", ";;", ";&", "|&", "<<", ">>",
    "<&", ">&", "<>", ">|", "&>", ";", "&", "|", "<", ">",
)
SEP = frozenset({"||", "&&", ";", "&", "|", "|&", "\n", ";;", ";&", ";;&", "(", ")"})
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ASSIGN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=")
PARAM_HEAD_RE = re.compile(r"[!#]?([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!-])?(\[[^\]$`\"']*\])?")
_PLAIN_CMD, _PLAIN_DQ = re.compile(r"[^ \t\n;&|()<>\\'\"$`]+"), re.compile(r'[^"\\$`]+')
_PLAIN_PARAM, _PLAIN_GLOB, _PLAIN_HD = re.compile(r"[^}\\'\"$`]+"), re.compile(r"[^)(\\'\"$`]+"), re.compile(r"[^\\$`]+")
_ANSI_SIMPLE = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n",
    "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?",
}
_ANSI_ESC_RE = re.compile(
    r"\\([abefnrtv\\'\"?E]|x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|c[\s\S])"
)


class ShellLimit(Exception):
    """Fail-closed scanner limit carrying exact cause and 1-based line."""

    def __init__(self, cause: str, line: int) -> None:
        super().__init__(cause)
        self.cause = cause
        self.line = line


@dataclass
class Word:
    line: int
    raw: str = ""
    val: str = ""
    quoted: bool = False
    dyn: bool = False
    parts: list[str] = field(default_factory=list)
    status: bool = False
    arr: list[Word] | None = None
    res: bool = False
    subs: list[int] = field(default_factory=list)
    arith: list[str] = field(default_factory=list)
    aparts: list[str] = field(default_factory=list)
    here: tuple[str, int, bool, int | None] | None = None


@dataclass
class Op:
    line: int
    raw: str


Token = Word | Op


@dataclass
class _Frame:
    mode: str
    term: str
    toks: list[Token] | None = None
    ctx: list[str] | None = None
    pend: list[list[object]] | None = None
    word: Word | None = None
    arr: Word | None = None
    casew: Word | None = None
    depth: int = 0
    op: str = ""
    indq: bool = False
    open_at: int = 1
    arith_start: int = -1
    arith_word: bool = False
    anames: list[str] = field(default_factory=list)


def unescape_ansi(body: str) -> tuple[str, bool]:
    """Deterministically unescape Bash $'...' ANSI-C escapes; NUL truncates this piece."""
    bad = nul = False

    def repl(m: re.Match[str]) -> str:
        nonlocal bad, nul
        if nul:
            return ""
        g = m.group(1)
        if g in _ANSI_SIMPLE:
            ch = _ANSI_SIMPLE[g]
        elif g[0] in "xuU":
            cp = int(g[1:], 16)
            if g[0] != "x" and (cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF):
                bad = True
                return ""
            ch = chr(cp)
        elif "0" <= g[0] <= "7":
            ch = chr(int(g, 8) & 0xFF)
        else:
            cp = ord(g[1])
            ch = chr(((cp - 0x20) if 0x61 <= cp <= 0x7A else cp) ^ 0x40)
        if ch == "\0":
            nul = True
        return ch

    out = _ANSI_ESC_RE.sub(repl, body)
    return out.split("\0", 1)[0], bad


class Lexer:
    def __init__(
        self, src: str, line: int = 1, mode: str = "CMD", depth: int = 0,
        posix: bool = False, list_offset: int = 0, here_offset: int = 0, bt_offset: int = 0,
    ) -> None:
        self.posix, self.ambiguous, self.memo, self.sublists = posix, False, {}, set()
        self.s, self.n, self.i, self.line = src, len(src), 0, line
        self.lists: list[list[Token]] = []
        self.comments: list[tuple[int, str, bool]] = []
        self.jobs: list[tuple[str, int, str, int, int | None, int | None]] = []
        self.base, self.steps, self.maxd, self.anames = depth, 0, 0, set()
        self.list_offset, self.here_next, self.bt_next, self.ctx_depth = list_offset, here_offset, bt_offset, 0
        self.stack: list[_Frame] = [_Frame("CMD", "", toks=[], ctx=[], pend=[], open_at=line)] if mode == "CMD" else [_Frame("HD", "", word=Word(line), open_at=line)]
        self._check()

    def _push(self, f: _Frame) -> None:
        f.open_at = self.line
        self.stack.append(f)
        self._check()

    def _ctx(self, f: _Frame, tag: str | None = None) -> None:
        assert f.ctx is not None
        if tag is None:
            self.ctx_depth -= 1
            f.ctx.pop()
            return
        f.ctx.append(tag)
        self.ctx_depth += 1
        self._check()

    def _check(self) -> None:
        d = self.base + len(self.stack) + self.ctx_depth
        self.maxd = max(self.maxd, d)
        if d > MAX_DEPTH:
            raise ShellLimit("shell-nesting", self.line)

    def _skip(self, i: int) -> int:
        while self.s.startswith("\\\n", i):
            i, self.steps = i + 2, self.steps + 1
        return i

    def _at(self, k: int) -> tuple[str, int]:
        i = self.i
        for _ in range(k):
            i = self._skip(i) + 1
        i = self._skip(i)
        return (self.s[i] if i < self.n else ""), i + 1

    def _adv(self, j: int) -> None:
        j = min(j, self.n)
        self.line, self.steps, self.i = self.line + self.s.count("\n", self.i, j), self.steps + j - self.i, j

    def _w(self, f: _Frame) -> Word:
        if f.word is None:
            f.word = Word(self.line)
        return f.word

    def _add(self, f: _Frame, text: str, static: bool = True) -> None:
        wd = self._w(f)
        wd.raw, wd.val = wd.raw + text, (wd.val + text if static else wd.val)

    def _add_span(self, f: _Frame, pat: re.Pattern[str], static: bool = True) -> None:
        m = pat.match(self.s, self.i)
        end = m.end() if m is not None else self.i + 1
        self._add(f, self.s[self.i : end], static)
        self._adv(end)

    def _dynamic(self, f: _Frame) -> None:
        wd = self._w(f)
        wd.dyn, wd.val = True, wd.val + "\0"

    @staticmethod
    def _cmdpos(f: _Frame) -> bool:
        toks = f.toks or []
        for t in reversed(toks):
            if isinstance(t, Op):
                return t.raw in SEP or t.raw == "pat)"
            if t.res and t.raw in (CMDPOS_WORDS | {"fi", "done", "esac", "}"}):
                return True
            return len(toks) > 1 and isinstance(toks[-2], Word) and toks[-2].res and toks[-2].raw in ("function", "coproc")
        return True

    def _end_word(self, f: _Frame) -> None:
        wd = f.word
        if wd is None:
            return
        f.word = None
        assert f.ctx is not None and f.toks is not None and f.pend is not None
        if f.ctx and f.ctx[-1] == "A":
            assert f.arr is not None and f.arr.arr is not None
            f.arr.arr.append(wd)
            return
        plain, top = (not wd.quoted and not wd.dyn), (f.ctx[-1] if f.ctx else "")
        if f.pend and f.pend[-1][1] is None:
            f.pend[-1][1] = wd
            f.toks.append(wd)
            return
        if top == "D":
            if plain and wd.raw == "]]":
                self._ctx(f)
            f.toks.append(wd)
            return
        pos = self._cmdpos(f)
        last = next((t for t in reversed(f.toks) if t.raw != "\n"), None)
        if plain and top == "cw" and wd.raw == "in" and last is not f.casew:
            f.ctx[-1] = "cp"
            f.toks.extend((wd, Op(wd.line, "pat(")))
            return
        if plain and top == "cp" and wd.raw == "esac":
            wd.res = True
            if f.toks and isinstance(f.toks[-1], Op) and f.toks[-1].raw in ("pat(", "\n"):
                self._ctx(f)
                f.toks.append(wd)
                return
        if plain and pos and top != "cp":
            if wd.raw == "[[":
                self.ambiguous = True
            wd.res = wd.raw in RES_WORDS and not (self.posix and wd.raw == "[[")
            if wd.raw == "case":
                self._ctx(f, "cw")
                f.casew = wd
            elif wd.raw == "esac" and top == "cb":
                self._ctx(f)
            elif wd.raw == "[[" and not self.posix:
                self._ctx(f, "D")
            elif wd.raw == "{":
                self._ctx(f, "{")
            elif wd.raw == "}":
                if top == "{":
                    self._ctx(f)
                elif f.term == "}" and not f.ctx:
                    f.toks.append(Op(wd.line, "\n"))
                    self._close_cmd(f)
                    return
                else:
                    raise ShellLimit("shell-unbalanced", wd.line)
        f.toks.append(wd)

    def _close_cmd(self, f: _Frame) -> None:
        assert f.ctx is not None and f.toks is not None and f.pend is not None
        if f.ctx:
            raise ShellLimit("shell-unbalanced", self.line)
        list_id = self.list_offset + len(self.lists)
        self.lists.append(f.toks)
        self.stack.pop()
        if f.term:
            self.sublists.add(list_id)
            if self.stack and f.term in (")", "}"):
                self._w(self.stack[-1]).subs.append(list_id)
        if self.stack and f.pend:
            parent = next((g for g in reversed(self.stack) if g.mode == "CMD"), None)
            if parent is not None and parent.pend is not None:
                parent.pend.extend(f.pend)

    def _scan_ansi_end(self, j: int) -> int:
        s, n = self.s, self.n
        while j < n and s[j] != "'":
            j += 2 if s[j] == "\\" else 1
        return j

    def _find_sq(self) -> int:
        k = self.s.find("'", self.i + 1)
        if k < 0:
            raise ShellLimit("shell-unterminated-quote", self.line)
        return k

    @staticmethod
    def _merge_exp(o: Word, wd: Word, *, to_aparts: bool = False) -> None:
        o.status |= wd.status
        o.subs.extend(wd.subs)
        o.aparts.extend(wd.aparts)
        (o.aparts if to_aparts else o.parts).extend(wd.parts)

    def _dollar(self, f: _Frame) -> None:
        c1, j1 = self._at(1)
        c2, j2 = self._at(2)
        wd = self._w(f)
        if c1 == "(":
            is_arith = c2 == "(" and self._arith_ok(j2)
            wd.raw += "$((" if is_arith else "$("
            self._dynamic(f)
            self._adv(j2 if is_arith else j1)
            self._push(_Frame("ARITH", "))", arith_start=self.i, arith_word=True) if is_arith else _Frame("CMD", ")", toks=[], ctx=[], pend=[]))
        elif c1 == "[":
            self.ambiguous = True
            if self.posix:
                self._add(f, "$", f.mode != "PARAM")
                self._adv(self.i + 1)
                return
            self._dynamic(f)
            self._adv(j1)
            self._push(_Frame("ARITH", "]", arith_start=self.i, arith_word=True))
        elif c1 == "{":
            self._dynamic(f)
            if c2 and c2 in " \t\n|":
                self._adv(j2 if c2 == "|" else j1)
                self._push(_Frame("CMD", "}", toks=[], ctx=[], pend=[]))
                return
            m = PARAM_HEAD_RE.match(self.s, j1)
            assert m is not None
            name = m.group(1) or ""
            wd.raw += "${" + m.group(0)
            wd.parts.append(name)
            wd.status |= name in ("?", "PIPESTATUS")
            self._adv(m.end())
            self._push(_Frame("PARAM", "}", op=self._at(0)[0], indq=f.mode in ("DQ", "HD") or f.indq))
        elif c1 == "'" and f.mode not in ("DQ", "HD"):
            self.ambiguous = True
            if self.posix:
                self._add(f, "$", f.mode != "PARAM")
                self._adv(self.i + 1)
                return
            start_line, j = self.line, self._scan_ansi_end(j1)
            if j >= self.n:
                raise ShellLimit("shell-unterminated-quote", start_line)
            body, bad = unescape_ansi(self.s[j1:j])
            wd.quoted, wd.dyn = True, wd.dyn | bad
            self._add(f, body, f.mode != "PARAM")
            self._adv(j + 1)
        elif c1 == '"' and f.mode == "CMD":
            self._adv(j1 - 1)
        elif c1 and c1.isascii() and (c1.isalnum() or c1 in "_@*#?$!-"):
            m = NAME_RE.match(self.s, j1 - 1)
            name = m.group() if m else c1
            wd.raw += "$" + name
            self._dynamic(f)
            wd.parts.append(name)
            wd.status |= name in ("?", "PIPESTATUS")
            self._adv(j1 - 1 + len(name))
        else:
            self._add(f, "$")
            self._adv(self.i + 1)

    def _arith_ok(self, j: int) -> bool:
        s, n, memo, key = self.s, self.n, self.memo, j - 1
        if key in memo:
            return memo[key]
        open_, i = [key], j
        while i < n and open_:
            c = s[i]
            if c == "\\":
                i += 1
            elif c == "$" and (p := self._skip(i + 1)) < n and s[p] == "'":
                i = self._scan_ansi_end(p + 1)
                if i >= n:
                    break
            elif c == "'":
                i = s.find("'", i + 1)
                if i < 0:
                    break
            elif c == '"':
                i += 1
                while i < n and s[i] != '"':
                    i += 2 if s[i] == "\\" else 1
            elif c == "(":
                open_.append(i)
            elif c == ")":
                memo[open_.pop()] = s.startswith(")", self._skip(i + 1))
            i += 1
        self.steps += max(0, (i if i >= 0 else n) - j)
        for p in open_:
            memo[p] = False
        return memo[key]

    def _backtick(self, f: _Frame) -> None:
        i, out, dq, start = self.i + 1, [], (f.mode == "DQ" or f.indq), self.line
        while i < self.n and self.s[i] != "`":
            if self.s[i] == "\\" and i + 1 < self.n:
                c = self.s[i + 1]
                out.append(c if c in "`\\$" or (dq and c == '"') else "\\" + c)
                i += 2
            else:
                out.append(self.s[i])
                i += 1
        if i >= self.n:
            raise ShellLimit("shell-unterminated-quote", start)
        bid, self.bt_next = self.bt_next, self.bt_next + 1
        self.jobs.append(("".join(out), start, "CMD", self.base + len(self.stack), None, bid))
        wd = self._w(f)
        wd.raw += "`"
        wd.subs.append(-1 - bid)
        self._dynamic(f)
        self._adv(i + 1)

    def _heredocs(self, f: _Frame) -> None:
        assert f.pend is not None
        for entry in f.pend:
            strip, wd = bool(entry[0]), entry[1]
            if not isinstance(wd, Word):
                continue
            delim, body, start, cont = wd.val, [], self.line, False
            while self.i < self.n:
                e = self.s.find("\n", self.i)
                e = self.n if e < 0 else e
                ln = self.s[self.i : e]
                probe = ln.lstrip("\t") if strip else ln
                self._adv(min(e + 1, self.n))
                if not cont and probe == delim:
                    break
                body.append(ln)
                cont = False if wd.quoted else ((len(ln) - len(ln.rstrip("\\"))) % 2 == 1)
            hid: int | None = None
            text = "\n".join(body) + "\n"
            if not wd.quoted and any("$" in b or "`" in b for b in body):
                hid = self.here_next
                self.here_next += 1
                self.jobs.append((text, start, "HD", self.base + len(self.stack), hid, None))
            wd.here = (text, start, wd.quoted, hid)
        f.pend = []

    def _common_exp(self, f: _Frame, c: str, allow_dq: bool) -> bool:
        if c == "\\":
            self._adv(self.i + 2)
        elif c == "$":
            self._dollar(f)
        elif c == "`":
            self._backtick(f)
        elif allow_dq and c == '"':
            self._adv(self.i + 1)
            self._push(_Frame("DQ", '"'))
        else:
            return False
        return True

    def run(self) -> Lexer:
        handlers = {"CMD": self._step_cmd, "DQ": self._step_dq, "PARAM": self._step_param, "ARITH": self._step_arith, "GLOB": self._step_glob}
        while self.stack:
            f, old = self.stack[-1], self.i
            self.i = self._skip(self.i)
            self.line += (self.i - old) // 2
            if self.i >= self.n:
                if f.mode == "HD":
                    self.stack.pop()
                    continue
                if f.mode != "CMD" or f.term:
                    raise ShellLimit("shell-unterminated-" + {"DQ": "quote", "CMD": "substitution"}.get(f.mode, "expansion"), f.open_at)
                self._end_word(f)
                self._close_cmd(f)
                continue
            fn = handlers.get(f.mode)
            if fn is not None:
                fn(f, self.s[self.i])
            else:
                if not self._common_exp(f, self.s[self.i], False):
                    m = _PLAIN_HD.match(self.s, self.i)
                    self._adv(m.end() if m is not None else self.i + 1)
                f.word = None
        return self

    def _step_dq(self, f: _Frame, c: str) -> None:
        if c == '"':
            self.stack.pop()
            wd, o = f.word, self._w(self.stack[-1])
            o.quoted = True
            if wd is not None:
                o.raw, o.val, o.dyn = o.raw + '"' + wd.raw + '"', o.val + wd.val, o.dyn | wd.dyn
                o.arith.extend(wd.arith)
                self._merge_exp(o, wd)
            else:
                o.raw += '""'
            self._adv(self.i + 1)
        elif c == "\\" and self.i + 1 < self.n:
            d = self.s[self.i + 1]
            self._add(f, d if d in '"\\$`' else "\\" + d)
            self._adv(self.i + 2)
        elif c == "$":
            self._dollar(f)
        elif c == "`":
            self._backtick(f)
        else:
            self._add_span(f, _PLAIN_DQ)

    def _step_param(self, f: _Frame, c: str) -> None:
        if c == "}":
            self.stack.pop()
            o = self._w(self.stack[-1])
            if f.word is not None:
                o.raw += f.word.raw
                self._merge_exp(o, f.word)
            o.raw += "}"
            self._adv(self.i + 1)
        elif c == "'":
            quotes = not f.indq or f.op in "#%/^,"
            if not quotes:
                self.ambiguous, quotes = True, not self.posix
            if quotes:
                self._adv(self._find_sq() + 1)
            else:
                self._add(f, c, False)
                self._adv(self.i + 1)
        elif not self._common_exp(f, c, True):
            self._add_span(f, _PLAIN_PARAM, False)

    def _step_arith(self, f: _Frame, c: str) -> None:
        if f.depth == 0 and (c == "]" if f.term == "]" else c == ")"):
            expr = self.s[f.arith_start : self.i] if f.arith_start >= 0 else ""
            j = self._skip(self.i + 1) + 1 if f.term == "))" else self.i + 1
            self.stack.pop()
            if self.stack:
                top_f = self.stack[-1]
                tgt = self._w(top_f) if f.arith_word else (top_f.toks[-1] if top_f.toks and isinstance(top_f.toks[-1], Word) else None)
                if tgt is not None:
                    if f.arith_word or tgt.raw == "((":
                        tgt.arith.append(expr)
                    tgt.aparts.extend(f.anames)
                    if f.word is not None:
                        self._merge_exp(tgt, f.word, to_aparts=True)
            self._adv(j)
            return
        if c in "([" and (c == "(") == (f.term == "))"):
            f.depth += 1
        elif c in ")]" and (c == ")") == (f.term == "))"):
            f.depth -= 1
        m = NAME_RE.match(self.s, self.i)
        if m is not None:
            self.anames.add(m.group())
            f.anames.append(m.group())
            self._adv(m.end())
        elif c == "'":
            k = self.s.find("'", self.i + 1)
            self._adv(self.i + 1 if k < 0 else k + 1)
        elif not self._common_exp(f, c, True):
            self._adv(self.i + 1)

    def _step_glob(self, f: _Frame, c: str) -> None:
        if c == ")":
            self.stack.pop()
            o = self._w(self.stack[-1])
            if f.word is not None:
                o.raw += f.word.raw
                self._merge_exp(o, f.word)
            o.raw += ")"
            self._adv(self.i + 1)
        elif c == "(":
            self._adv(self.i + 1)
            self._push(_Frame("GLOB", ")"))
        elif c == "'":
            self._adv(self._find_sq() + 1)
        elif not self._common_exp(f, c, True):
            self._add_span(f, _PLAIN_GLOB)

    def _step_cmd(self, f: _Frame, c: str) -> None:
        s = self.s
        assert f.ctx is not None and f.toks is not None and f.pend is not None
        top = f.ctx[-1] if f.ctx else ""
        if c in " \t":
            self._end_word(f)
            if self.stack[-1] is f:
                self._adv(self.i + 1)
        elif c == "\n":
            self._end_word(f)
            if self.stack[-1] is not f:
                return
            ln, top = self.line, (f.ctx[-1] if f.ctx else "")
            self._adv(self.i + 1)
            if top not in ("A", "D"):
                f.toks.append(Op(ln, "\n"))
            if f.pend:
                self._heredocs(f)
        elif c == "#" and f.word is None:
            e = s.find("\n", self.i)
            e = self.n if e < 0 else e
            prev = f.toks[-1] if f.toks else None
            self.comments.append((self.line, s[self.i : e], prev is None or (isinstance(prev, Op) and prev.raw == "\n")))
            self._adv(e)
        elif c == "\\":
            self._w(f).quoted = True
            self._add(f, s[self.i + 1 : self.i + 2])
            self._adv(self.i + 2)
        elif c == "'":
            k = self._find_sq()
            wd = self._w(f)
            wd.quoted, wd.raw, wd.val = True, wd.raw + s[self.i : k + 1], wd.val + s[self.i + 1 : k]
            self._adv(k + 1)
        elif c == '"':
            self._w(f).quoted = True
            self._adv(self.i + 1)
            self._push(_Frame("DQ", '"'))
        elif c == "$":
            self._dollar(f)
        elif c == "`":
            self._backtick(f)
        elif c in ("(", ")"):
            self._paren(f, c, top)
        elif c in BREAK:
            self._operator(f, top)
        else:
            self._add_span(f, _PLAIN_CMD)

    def _paren(self, f: _Frame, c: str, top: str) -> None:
        assert f.ctx is not None and f.toks is not None
        if c == "(":
            wd = f.word
            if wd is not None and not wd.dyn and not wd.quoted and ASSIGN_RE.fullmatch(wd.raw) and top != "D":
                wd.arr, f.arr, f.word = [], wd, None
                f.toks.append(wd)
                self._ctx(f, "A")
                self._adv(self.i + 1)
                return
            if top == "D" or (wd is not None and wd.raw[-1:] in ("?", "*", "+", "@", "!") and not (wd.raw == "!" and top != "cp" and self._cmdpos(f))):
                if top == "D" and wd is None:
                    self._w(f)
                self._w(f).raw += "("
                self._adv(self.i + 1)
                self._push(_Frame("GLOB", ")"))
                return
            self._end_word(f)
            c2, j2 = self._at(1)
            forloop = bool(f.toks) and isinstance(f.toks[-1], Word) and f.toks[-1].raw == "for"
            if c2 == "(" and (self._cmdpos(f) or forloop) and top != "cp":
                if self.posix:
                    self.ambiguous = True
                elif self._arith_ok(j2):
                    self.ambiguous = True
                    f.toks.append(Word(self.line, "((", "((", dyn=True))
                    self._adv(j2)
                    self._push(_Frame("ARITH", "))", depth=0, arith_start=self.i))
                    return
            if top == "cp":
                self._adv(self.i + 1)
                return
            self._ctx(f, "(")
            f.toks.append(Op(self.line, "("))
            self._adv(self.i + 1)
            return
        self._end_word(f)
        top, ln = (f.ctx[-1] if f.ctx else ""), self.line
        self._adv(self.i + 1)
        if top == "A":
            self._ctx(f)
        elif top == "(":
            self._ctx(f)
            f.toks.append(Op(ln, ")"))
        elif top == "cp":
            f.ctx[-1] = "cb"
            f.toks.append(Op(ln, "pat)"))
        elif top == "" and f.term == ")":
            f.toks.append(Op(ln, "\n"))
            self._close_cmd(f)
        else:
            raise ShellLimit("shell-unbalanced", ln)

    def _operator(self, f: _Frame, top: str) -> None:
        assert f.ctx is not None and f.toks is not None and f.pend is not None
        (c0, j0), (c1, j1), (c2, j2) = self._at(0), self._at(1), self._at(2)
        op = next(o for o in OPS if (c0 + c1 + c2).startswith(o))
        j = (j0, j1, j2)[len(op) - 1]
        if op in ("<", ">") and c1 == "(" and top != "D":
            self._dynamic(f)
            self._w(f).raw += op + "("
            self._adv(j1)
            self._push(_Frame("CMD", ")", toks=[], ctx=[], pend=[]))
            return
        if op[0] in "<>" and f.word is not None and f.word.raw.isdigit() and not f.word.quoted:
            f.word = None
        self._end_word(f)
        if self.stack[-1] is not f:
            return
        top = f.ctx[-1] if f.ctx else ""
        if top == "D":
            f.toks.append(Word(self.line, op, op))
        elif op in ("<", ">") and c1 == "#" and c2 == "(":
            c3, j3 = self._at(3)
            if c3 == "(" and self._arith_ok(j3):
                f.toks.extend((Op(self.line, op), Word(self.line, "#((", "\0", dyn=True)))
                self._adv(j3)
                self._push(_Frame("ARITH", "))", depth=0, arith_start=self.i))
                return
            f.toks.append(Op(self.line, op))
        elif top == "cp" and op == "|":
            pass
        else:
            if op in ("<<", "<<-"):
                f.pend.append([op == "<<-", None])
            if op in (";;", ";&", ";;&") and top == "cb":
                f.ctx[-1] = "cp"
                f.toks.extend((Op(self.line, op), Op(self.line, "pat(")))
            else:
                f.toks.append(Op(self.line, op))
        self._adv(j)

