"""PowerShell lexer (v0.13.0 Shard B, rank 1: stdlib-only)."""

from __future__ import annotations

from dataclasses import dataclass, field
import re

SQ = "'‘’‚‛"
DQ = '"“”„'
DASH = "-–—―"
MAX_DEPTH = 64

PWSH_WS_STR = "\t\n\x0b\x0c\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
PWSH_WS = frozenset(PWSH_WS_STR)
TERM = PWSH_WS | frozenset(";|&(){},")
KW = frozenset(
    "if elseif else foreach for while do until switch function filter workflow "
    "param begin process end dynamicparam clean try catch finally trap return "
    "throw exit break continue in class enum using data static hidden".split()
)
VALKW = frozenset({"return", "throw", "exit"})
CMD_HEAD_KW = frozenset({"function", "filter", "workflow", "using", "class", "enum", "in"})

_HEX = frozenset("0123456789abcdefABCDEF")
_VAR_SCOPES = frozenset({"variable", "global", "script", "local", "private"})
NUM_RE = re.compile(
    r"(0[xX][0-9a-fA-F]+|0[bB][01]+|[0-9]+(\.(?!\.)[0-9]*)?([eE][+-]?[0-9]+)?)"
    r"([uU][lsynLSYN]?|[lsynLSYNdD])?([kmgtpKMGTP][bB])?"
)
REDIR_RE = re.compile(r"[0-9*]?>>?(&[0-9])?|<")
ASSIGN_RE = re.compile(r"[-+*/%?]?\??=(?!=)")


# Unicode 16.0 letters (BMP only) that CPython 3.11-3.13 databases still classify as unassigned; 3.14 already has them.
_UNICODE16_BMP_ALPHA = frozenset("\u1c89\u1c8a\ua7cb\ua7cc\ua7cd\ua7da\ua7db\ua7dc")


def is_word_char(c: str) -> bool:
    return c == "_" or c.isalpha() or c.isdecimal() or c in _UNICODE16_BMP_ALPHA


def decode_backtick(s: str, i: int) -> tuple[str, int]:
    n = len(s)
    if i + 1 >= n:
        return "", n
    if s[i + 1] == "u" and i + 2 < n and s[i + 2] == "{":
        j = i + 3
        while j < n and j < i + 9 and s[j] in _HEX:
            j += 1
        if j > i + 3 and j < n and s[j] == "}":
            cp = int(s[i + 3 : j], 16)
            if cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                return chr(cp), j + 1
    return s[i + 1], i + 2


def _unescape_backticks(text: str) -> str:
    if "`" not in text:
        return text
    out, idx, n = [], 0, len(text)
    while idx < n:
        if text[idx] == "`" and idx + 1 < n:
            ch, idx = decode_backtick(text, idx)
            out.append(ch)
        else:
            out.append(text[idx])
            idx += 1
    return "".join(out)


def unescape_var_name(raw_name: str) -> str:
    """Normalize a PowerShell variable name, unescaping backticks and `u{...}."""
    inner = raw_name[1:-1] if raw_name.startswith("{") and raw_name.endswith("}") else raw_name
    return _unescape_backticks(inner).lower()


class PwshLimit(Exception):
    """Fail-closed PowerShell parse limit."""

    def __init__(self, cause: str, line: int) -> None:
        super().__init__(cause)
        self.cause = cause
        self.line = line


@dataclass(slots=True)
class Token:
    k: str
    s: int
    line: int
    v: str = ""
    e: int = 0
    kids: list[Token] | None = None
    op: str = ""
    dyn: bool = False
    eline: int = 0
    names: list[str] = field(default_factory=list)
    status: bool = False
    subs: list[Token] = field(default_factory=list)


@dataclass(slots=True)
class _Frame:
    kind: str  # "code" | "dq" | "here"
    term: str = ""
    toks: list[Token] | None = None
    mode: str = "S"  # S statement, C command args, E expr, K hash/call, W word
    tok: Token | None = None
    is_hash: bool = False
    gen: Token | None = None
    member: bool = False
    nb: int = 0
    buf: list[str] = field(default_factory=list)
    gen_buf: list[str] = field(default_factory=list)
    gen_ident_ok: bool = True


@dataclass(slots=True)
class LexResult:
    tokens: list[Token]
    extents: list[tuple[int, int]]
    comments: list[tuple[int, str]]
    max_depth: int
    line_count: int
    token_count: int


def count_lines(text: str) -> int:
    """Count physical lines in LF-normalized text."""
    return 0 if not text else text.count("\n") + (0 if text.endswith("\n") else 1)


def decode_pwsh(source: bytes) -> str:
    """Decode PowerShell bytes: reject UTF-32 BOM, decode UTF-8/UTF-16, normalize CRLF/CR->LF."""
    if source.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        raise PwshLimit("powershell-encoding", 1)
    try:
        if source.startswith(b"\xef\xbb\xbf"):
            text = source[3:].decode("utf-8")
        elif source.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = source.decode("utf-16")
        else:
            text = source.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PwshLimit("powershell-encoding", 1) from exc
    return text.replace("\r\n", "\n").replace("\r", "\n")


class _Lexer:
    def __init__(self, src: str) -> None:
        self.s, self.n, self.i, self.line = src, len(src), 0, 1
        self.ext: list[tuple[int, int]] = []
        self.comments: list[tuple[int, str]] = []
        self.maxd, self.no_close_brace = 1, self.n + 1
        self.st: list[_Frame] = [_Frame("code", "", [])]

    def _match_var(self, start: int) -> tuple[int, str] | None:
        src, n = self.s, self.n
        if start + 1 >= n or src[start] != "$":
            return None
        p = start + 1
        if src[p] == "{":
            if start >= self.no_close_brace:
                return None
            q = p + 1
            while q < n:
                if src[q] == "`":
                    _, q = decode_backtick(src, q)
                elif src[q] == "}":
                    return q + 1, src[p : q + 1]
                else:
                    q += 1
            self.no_close_brace = start
            return None
        r = p
        while r < n:
            q = r
            while q < n and src[q].isascii() and (src[q].isalnum() or src[q] in "_?"):
                q += 1
            if q > r and q + 1 < n and src[q] == ":" and src[q + 1] != ":" and (is_word_char(src[q + 1]) or src[q + 1] == "?"):
                r = q + 1
            else:
                break
        end = r
        while end < n and (is_word_char(src[end]) or src[end] == "?"):
            end += 1
        return (end, src[p:end]) if end > r else ((p + 1, src[p]) if r == p and src[p] in "$^?" else None)

    def _start_gen(self, frame: _Frame, i: int, mode: str = "") -> None:
        frame.gen, frame.gen_ident_ok = Token("word", i, self.line), True
        frame.gen_buf.clear()
        if mode:
            frame.mode = mode

    def adv(self, j: int) -> None:
        self.line += self.s.count("\n", self.i, j)
        self.i = j

    def push(self, frame: _Frame) -> None:
        self.st.append(frame)
        if (depth := len(self.st)) > self.maxd:
            self.maxd = depth
        if depth > MAX_DEPTH:
            raise PwshLimit("powershell-nesting", self.line)

    def run(self) -> list[Token]:
        while True:
            frame = self.st[-1]
            if self.i >= self.n:
                if len(self.st) > 1:
                    err_line = frame.tok.line if frame.tok is not None else self.line
                    cause = "powershell-unterminated-string" if frame.kind == "dq" else "powershell-unterminated-here-string" if frame.kind == "here" else "powershell-unbalanced"
                    raise PwshLimit(cause, err_line)
                if frame.gen is not None:
                    self._endgen(frame)
                assert frame.toks is not None
                return frame.toks
            (self._code if frame.kind == "code" else self._dq if frame.kind == "dq" else self._here)(frame)

    def _dq(self, frame: _Frame) -> None:
        c, tok = self.s[self.i], frame.tok
        assert tok is not None
        if c == "`":
            if self.i + 1 >= self.n:
                raise PwshLimit("powershell-unterminated-string", tok.line)
            ch, j = decode_backtick(self.s, self.i)
            frame.buf.append(ch)
            return self.adv(j)
        if c in DQ:
            nxt = self.s[self.i + 1 : self.i + 2]
            if nxt and nxt in DQ:
                frame.buf.append('"')
                return self.adv(self.i + 2)
            self.adv(self.i + 1)
            return self._closestr(frame)
        self._strchar(frame, c)

    def _strchar(self, frame: _Frame, c: str) -> None:
        tok = frame.tok
        assert tok is not None
        if c == "$":
            if self.s.startswith("$(", self.i):
                start = self.i
                self.adv(self.i + 2)
                tok.dyn = True
                frame.buf.append("\0")
                sub = Token("sub", start, self.line, op="$(", kids=[])
                tok.subs.append(sub)
                return self.push(_Frame("code", ")", sub.kids, tok=sub))
            if (vm := self._match_var(self.i)) is not None:
                tok.dyn = True
                frame.buf.append("\0")
                self._record_var(tok, vm[1])
                return self.adv(vm[0])
        frame.buf.append(c)
        self.adv(self.i + 1)

    @staticmethod
    def _record_var(tok: Token, raw_name: str) -> None:
        name = unescape_var_name(raw_name)
        tok.names.append(name)
        base = name
        while ":" in base:
            pfx, rest = base.split(":", 1)
            if pfx not in _VAR_SCOPES:
                break
            base = rest.lstrip("\\/") if pfx == "variable" else rest
        if base in ("lastexitcode", "?"):
            tok.status = True

    def _here(self, frame: _Frame) -> None:
        c = self.s[self.i]
        if c == "\n" and (nxt := self.s[self.i + 1 : self.i + 2]) and nxt in DQ and self.s.startswith("@", self.i + 2):
            self.adv(self.i + 3)
            return self._closestr(frame)
        if c == "`":
            if self.s[self.i + 1 : self.i + 2] == "\n":
                frame.buf.append("\n")
                return self.adv(self.i + 1)
            ch, j = decode_backtick(self.s, self.i)
            frame.buf.append(ch)
            return self.adv(j)
        self._strchar(frame, c)

    def _closestr(self, frame: _Frame) -> None:
        self.st.pop()
        tok = frame.tok
        assert tok is not None
        tok.v = "".join(frame.buf)
        outer = self.st[-1]
        if outer.gen is not None:
            gen = outer.gen
            self._append_gen(outer, tok.v)
            gen.dyn |= tok.dyn
            gen.names.extend(tok.names)
            gen.subs.extend(tok.subs)
            gen.status |= tok.status
        else:
            tok.e = self.i
            self.ext.append((tok.s, tok.e))
            assert outer.toks is not None
            outer.toks.append(tok)
            if outer.mode in ("S", "K"):
                outer.mode = "E"

    @staticmethod
    def _append_gen(frame: _Frame, piece: str) -> None:
        frame.gen_buf.append(piece)
        if frame.gen_ident_ok and not all(is_word_char(ch) or ch == "." for ch in piece):
            frame.gen_ident_ok = False

    def _code(self, frame: _Frame) -> None:
        src, i, toks = self.s, self.i, frame.toks
        c, d = src[i], src[i + 1 : i + 2]
        assert toks is not None
        if frame.gen is not None:
            return self._generic(frame, c)
        if c == "\n" and toks and toks[-1].k == "op" and toks[-1].v in (",", "|", "||", "&&", "="):
            return self.adv(i + 1)
        if c in ("\n", ";"):
            toks.append(Token("nl" if c == "\n" else "op", i, self.line, c))
            frame.mode = "K" if frame.is_hash else "S"
            return self.adv(i + 1)
        if c in PWSH_WS:
            return self.adv(i + 1)
        if c == "`" and d != "" and d in PWSH_WS:
            return self.adv(i + 2)
        if c == "#":
            end = src.find("\n", i)
            end = self.n if end < 0 else end
            self.ext.append((i, end))
            self.comments.append((self.line, src[i:end]))
            return self.adv(end)
        if c == "<" and d == "#":
            end = src.find("#>", i + 2)
            if end < 0:
                raise PwshLimit("powershell-unterminated-comment", self.line)
            self.ext.append((i, end + 2))
            return self.adv(end + 2)
        if c == "@" and d and (d in SQ or d in DQ):
            return self._here_start(frame, i, d)
        if c in SQ:
            return self._sq_string(frame, i)
        if c in DQ:
            tok = Token("str", i, self.line)
            self.adv(i + 1)
            return self.push(_Frame("dq", tok=tok))
        if c in "({" or (c in "$@" and d == "(") or (c == "@" and d == "{"):
            return self._open_group(frame, i, c, d)
        if c in ")}" or (c == "]" and frame.term == "]" and frame.mode != "C" and frame.nb == 0):
            return self._close_group(frame, i, c)
        if c == "|" or (c == "&" and d == "&"):
            op = c + d if d == c else c
            toks.append(Token("op", i, self.line, op))
            frame.mode = "S"
            return self.adv(i + len(op))
        if c == ",":
            toks.append(Token("op", i, self.line, ","))
            return self.adv(i + 1)
        if c == "&":
            is_start = frame.mode == "S"
            toks.append(Token("inv" if is_start else "op", i, self.line, "&"))
            frame.mode = "C" if is_start else "S"
            return self.adv(i + 1)
        if frame.mode == "S":
            self._start(frame, c, d)
        elif frame.mode == "C":
            self._arg(frame, c, d)
        else:
            self._expr(frame, c)

    def _here_start(self, frame: _Frame, i: int, quote: str) -> None:
        src = self.s
        e = i + 2
        while e < self.n and src[e] != "\n" and src[e] in PWSH_WS:
            e += 1
        if src[e : e + 1] != "\n":
            raise PwshLimit("powershell-here-string-header", self.line)
        tok = Token("str", i, self.line)
        if quote in DQ:
            self.adv(e)
            self.push(_Frame("here", tok=tok))
            return
        j = e
        while True:
            if j < 0 or j >= self.n:
                raise PwshLimit("powershell-unterminated-here-string", tok.line)
            nxt = src[j + 1 : j + 2]
            if nxt and nxt in SQ and src.startswith("@", j + 2):
                break
            j = src.find("\n", j + 1)
        tok.v = src[e + 1 : j]
        tok.e = j + 3
        self.ext.append((i, j + 3))
        assert frame.toks is not None
        frame.toks.append(tok)
        self.adv(j + 3)
        if frame.mode in ("S", "K"):
            frame.mode = "E"

    def _sq_string(self, frame: _Frame, i: int) -> None:
        src, start_line = self.s, self.line
        j = i + 1
        out: list[str] = []
        while True:
            while j < self.n and src[j] not in SQ:
                out.append(src[j])
                j += 1
            if j >= self.n:
                raise PwshLimit("powershell-unterminated-string", start_line)
            nxt = src[j + 1 : j + 2]
            if nxt and nxt in SQ:
                out.append("'")
                j += 2
                continue
            break
        assert frame.toks is not None
        frame.toks.append(Token("str", i, start_line, "".join(out), j + 1))
        self.ext.append((i, j + 1))
        self.adv(j + 1)
        if frame.mode in ("S", "K"):
            frame.mode = "E"

    def _open_group(self, frame: _Frame, i: int, c: str, d: str) -> None:
        src = self.s
        op = c if c in "({" else c + d
        tok = Token("grp", i, self.line, op=op, kids=[])
        assert frame.toks is not None
        frame.toks.append(tok)
        toks, prev = frame.toks, frame.mode
        attr_open = False
        if op == "(":
            k = len(toks) - 2
            while k >= 0 and toks[k].k == "nl":
                k -= 1
            if k >= 0 and toks[k].k == "id":
                m = k - 1
                while m >= 0 and (toks[m].k in ("id", "nl") or (toks[m].k == "op" and toks[m].v == ".")):
                    m -= 1
                attr_open = m >= 0 and toks[m].k == "op" and toks[m].v == "["
        glued = attr_open or (
            op == "(" and prev in ("E", "K") and len(toks) > 1 and toks[-2].k == "id"
            and not (len(toks) > 2 and toks[-3].v in ("-", "!"))
            and (toks[-2].e == i or (toks[-2].e < i and all(ch in PWSH_WS for ch in src[toks[-2].e : i]) and len(toks) > 2 and toks[-3].v == "["))
        )
        if op != "{" and frame.mode in ("S", "K"):
            frame.mode = "E"
        self.adv(i + len(op))
        term = ")" if op[-1] == "(" else "}"
        is_key = op == "@{" or glued
        self.push(_Frame("code", term, tok.kids, "K" if is_key else "S", tok, is_key))

    def _close_group(self, frame: _Frame, i: int, c: str) -> None:
        if frame.term != c:
            raise PwshLimit("powershell-unbalanced", self.line)
        self.st.pop()
        assert frame.tok is not None
        frame.tok.e = i + 1
        frame.tok.eline = self.line
        self.adv(i + 1)
        outer = self.st[-1]
        if outer.kind == "code" and outer.gen is None:
            assert outer.toks is not None
            k, kw = len(outer.toks) - 2, None
            last_tok = outer.toks[-1] if outer.toks else None
            while (
                last_tok is frame.tok
                and k >= 0
                and outer.toks[k].k != "nl"
                and outer.toks[k].v not in (";", "|", "||", "&&")
                and len(outer.toks) - k < 12
            ):
                if outer.toks[k].k == "kw":
                    kw = outer.toks[k].v
                    break
                k -= 1
            if kw is not None and frame.tok.op == "{":
                outer.mode = "S"
            elif kw == "param" and frame.tok.op == "(":
                outer.mode = "S"
                outer.toks.append(Token("nl", self.i, self.line, "\n"))

    def _start(self, frame: _Frame, c: str, d: str) -> None:
        src, i = self.s, self.i
        if (c == "$" and self._match_var(i) is not None) or c in "[!+" or c in DASH:
            frame.mode = "E"
            self._expr(frame, c)
            return
        if c == "." and (not d or d in PWSH_WS or d in "$(&{" or d in SQ or d in DQ):
            assert frame.toks is not None
            frame.toks.append(Token("inv", i, self.line, "."))
            frame.mode = "C"
            self.adv(i + 1)
            return
        match = NUM_RE.match(src, i)
        if match is not None and (
            match.end() >= self.n or src[match.end()] in TERM or src[match.end()] in "+-*/%.=]#"
        ):
            frame.mode = "E"
            self._expr(frame, c)
            return
        self._start_gen(frame, i, "W")
        self._generic(frame, c)

    def _arg(self, frame: _Frame, c: str, d: str) -> None:
        src, i = self.s, self.i
        assert frame.toks is not None
        if c == "." and frame.toks and frame.toks[-1].k == "grp" and frame.toks[-1].e == i and d and (d in SQ or d in DQ or d in "$("):
            self.adv(i + 1)
            return
        if c == "[" and frame.toks and frame.toks[-1].k == "grp" and frame.toks[-1].e == i and frame.toks[-1].op != "[":
            grp = Token("grp", i, self.line, op="[", kids=[])
            frame.toks.append(grp)
            self.adv(i + 1)
            self.push(_Frame("code", "]", grp.kids, "E", grp, True))
            return
        redir = REDIR_RE.match(src, i)
        if redir is not None:
            frame.toks.append(Token("redir", i, self.line, redir.group()))
            self.adv(redir.end())
            return
        if src.startswith("--%", i) and (i + 3 >= self.n or src[i + 3] in TERM):
            e, in_q = i + 3, False
            while e < self.n and src[e] != "\n" and (in_q or src[e] not in "|&"):
                in_q ^= src[e] == '"'
                e += 1
            frame.toks.append(Token("word", i, self.line, "--%", e))
            self.adv(e)
            return
        if c in DASH and (d.isalpha() or d in "_?"):
            e = i + 1
            while e < self.n:
                if src[e] == "`":
                    if src[e + 1 : e + 2] == "\n":
                        break
                    _, e = decode_backtick(src, e)
                    continue
                if src[e] in TERM or src[e] in ":.[" or src[e] in SQ or src[e] in DQ:
                    break
                e += 1
            tail = src[e : e + 1]
            if tail not in (".", "[") and not (tail and (tail in SQ or tail in DQ)):
                val = _unescape_backticks(src[i + 1 : e]).lower()
                has_colon = tail == ":"
                frame.toks.append(Token("par", i, self.line, val, e, op=":" if has_colon else ""))
                self.adv(e + (1 if has_colon else 0))
                return
        if c == "$":
            vm = self._match_var(i)
            if vm is not None:
                mend, raw_var = vm
                tail = src[mend : mend + 1]
                if mend >= self.n or tail in TERM or tail in ".[:=>" or tail in SQ or tail in DQ:
                    vname = unescape_var_name(raw_var)
                    tok = Token("var", i, self.line, vname, mend, dyn=True)
                    self._record_var(tok, raw_var)
                    frame.toks.append(tok)
                    self.adv(mend)
                    while self.i < self.n:
                        if src[self.i] == "." and self.i + 1 < self.n and is_word_char(src[self.i + 1]):
                            e = self.i + 1
                        elif src.startswith("::", self.i):
                            e = self.i + 2
                        else:
                            break
                        while e < self.n and is_word_char(src[e]):
                            e += 1
                        tok.op += src[self.i : e]
                        self.adv(e)
                    nxt, nxt2 = src[self.i : self.i + 1], src[self.i + 1 : self.i + 2]
                    if nxt == "." and nxt2 and (nxt2 in SQ or nxt2 in DQ or nxt2 in "$("):
                        self.adv(self.i + 1)
                        frame.member = True
                        return
                    if nxt == "[":
                        grp = Token("grp", self.i, self.line, op="[", kids=[])
                        frame.toks.append(grp)
                        self.adv(self.i + 1)
                        self.push(_Frame("code", "]", grp.kids, "E", grp, True))
                    return
        self._start_gen(frame, i)
        self._generic(frame, c)

    def _generic(self, frame: _Frame, c: str) -> None:
        src, i, tok = self.s, self.i, frame.gen
        assert tok is not None
        if c in TERM or c == ">" or (
            frame.mode == "W" and c == "=" and src[i + 1 : i + 2] in " \t\n="
            and frame.gen_buf and frame.gen_ident_ok and frame.is_hash
        ):
            return self._endgen(frame)
        if c == "`":
            if src[i + 1 : i + 2] == "\n":
                if frame.mode == "W" or (src[i + 2 : i + 3] in DASH and src[i + 2 : i + 3]):
                    self._endgen(frame)
                return self.adv(i + 2)
            ch, j = decode_backtick(src, i)
            if ch:
                self._append_gen(frame, ch)
            return self.adv(j)
        if c in SQ:
            j = i + 1
            while j < self.n and src[j] not in SQ:
                j += 1
            if j >= self.n:
                raise PwshLimit("powershell-unterminated-string", self.line)
            self._append_gen(frame, src[i + 1 : j])
            return self.adv(j + 1)
        if c in DQ:
            q = Token("str", i, self.line)
            self.adv(i + 1)
            return self.push(_Frame("dq", tok=q))
        if c == "$":
            if src[i + 1 : i + 2] == "(":
                tok.dyn, frame.gen_ident_ok = True, False
                frame.gen_buf.append("\0")
                sub = Token("sub", i, self.line, op="$(", kids=[])
                tok.subs.append(sub)
                self.adv(i + 2)
                return self.push(_Frame("code", ")", sub.kids, tok=sub))
            if (vm := self._match_var(i)) is not None:
                tok.dyn, frame.gen_ident_ok = True, False
                frame.gen_buf.append("\0")
                self._record_var(tok, vm[1])
                return self.adv(vm[0])
        self._append_gen(frame, c)
        self.adv(i + 1)

    def _endgen(self, frame: _Frame) -> None:
        tok = frame.gen
        assert tok is not None and frame.toks is not None
        frame.gen, frame.gen_ident_ok = None, True
        tok.v, tok.e = "".join(frame.gen_buf), self.i
        frame.gen_buf.clear()
        w = tok.v.lower()
        if frame.mode == "W":
            if w in KW and self.s[tok.s : tok.e].lower() == w:
                tok.k, tok.v = "kw", w
                frame.mode = "S" if w in VALKW or w not in CMD_HEAD_KW else "C"
            else:
                frame.mode = "C"
        frame.toks.append(tok)

    def _expr(self, frame: _Frame, c: str) -> None:
        src, i, toks = self.s, self.i, frame.toks
        assert toks is not None
        if c == "$" and (vm := self._match_var(i)) is not None:
            mend, raw_var = vm
            tok = Token("var", i, self.line, unescape_var_name(raw_var), mend, dyn=True)
            self._record_var(tok, raw_var)
            toks.append(tok)
            self.adv(mend)
            if frame.mode in ("S", "K"):
                frame.mode = "E"
            return
        if (assign := ASSIGN_RE.match(src, i)) is not None:
            toks.append(Token("op", i, self.line, "="))
            frame.mode = "S"
            return self.adv(assign.end())
        if is_word_char(c):
            e = i
            while e < self.n and (is_word_char(src[e]) or (frame.mode == "K" and src[e] in "-.")):
                e += 1
            w, wl = src[i:e], src[i:e].lower()
            if wl == "param" and frame.mode == "E" and toks and toks[-1].v == "]":
                toks.append(Token("kw", i, self.line, "param", e))
                return self.adv(e)
            if wl == "in" and frame.mode == "E":
                toks.append(Token("kw", i, self.line, "in", e))
                frame.mode = "S"
                return self.adv(e)
            toks.append(Token("id", i, self.line, w, e))
            self.adv(e)
            if frame.mode in ("S", "K"):
                frame.mode = "E"
            return
        if frame.term == "]":
            frame.nb += 1 if c == "[" else (-1 if c == "]" else 0)
        toks.append(Token("op", i, self.line, c, i + 1))
        self.adv(i + 1)
        if frame.mode in ("S", "K"):
            frame.mode = "E"


def lex_pwsh(src: str) -> LexResult:
    """Lex LF-normalized PowerShell source text into grouped tokens."""
    lexer = _Lexer(src)
    tokens = lexer.run()
    tok_count, stack = 0, [tokens]
    while stack:
        for tok in stack.pop():
            tok_count += tok.k != "nl"
            if tok.kids:
                stack.append(tok.kids)
            stack.extend(sub.kids for sub in tok.subs if sub.kids)
    return LexResult(tokens, lexer.ext, lexer.comments, lexer.maxd, count_lines(src), tok_count)
