"""Path-independent C/C++ preprocessing recognition. No expansion or branch selection.

A changed macro definition can retain the same computed-operand debt. Keywords
manufactured by macros are outside this scanner's coverage.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import re

from goodfence.layer_config import MAX_OPERAND_BYTES
from goodfence.model import (
    CPP_OP_COMPUTED, CPP_OP_CONDITIONAL, CPP_OP_EXPORTED, CPP_OP_TRIGRAPH_UNCERTAIN,
    CppLayerOp, ErrorFact,
)

_SPACE = re.compile(r"(?:[^\S\r\n]|[\ufeff\u180e])++")
# Batch ordinary ASCII tokens, retaining the last for contextual keywords.
_PLAIN = re.compile(
    r"""(?:((?!import|module|export|__has_)[A-Za-z_$][A-Za-z0-9_$]*+(?![\\'"\x80-\U0010ffff])"""
    r"""|[;=+\-,:*&|!~^>?])[ \t]*+)++"""
)
_SPLICE = re.compile(r"\\[ \t\v\f]*\n")
_TRI = re.compile(r"\?\?[=/]")
_WORD = r"(?:[A-Za-z0-9_$]|[^\x00-\x7f\s\ufeff\u180e])"
_ID = re.compile(_WORD + "++")
_JOIN = "(?:" + _SPLICE.pattern + ")*"
_PUNCT = re.compile("|".join(_JOIN.join(pair) for pair in ("%:%:", "<%", "%>", "<:", ":>", "##", "%:")))
_HEX = _JOIN + "[0-9a-fA-F]"
_UCN = re.compile(
    r"\\" + _JOIN + "(?:u(?:" + _HEX + "){4}|U(?:" + _HEX + "){8}|"
    + "u" + _JOIN + r"\{(?:" + _HEX + ")+" + _JOIN + r"\}|N" + _JOIN + r"\{(?:[^}\n\\]|"
    + _SPLICE.pattern + r")+\})"
)
_GAP = re.compile(r"[\s\ufeff\u180e]++")
_NAME = re.compile("(?:" + _WORD + "|" + _UCN.pattern + ")++")
_MODULE = re.compile(r"[A-Za-z0-9_$\x80-\U0010ffff.: ]+")
_NUMBER = re.compile(r"(?:" + _WORD + r"|\.)++")
_RAW = re.compile(r'''([A-Za-z0-9_{}[\]#<>%:;.?*+/^&|~!=,"'-]{0,16})\(''')
_BLOCK = re.compile(r"\*[/\\]")
_RUN = {q: re.compile(r"[^\\\n" + q + "]+") for q in ('"', "'", ">")}
_DIRECTIVES = {"include": "cpp-include", "import": "cpp-import",
               "include_next": "cpp-include-next", "embed": "cpp-embed"}
_PROBES = {"__has_include", "__has_include_next", "__has_embed"}
_NON_MODULE = set("""
    . -> :: = ( [ , + - * / % & | ! ~ ^ ? : < > int void char short long float double bool
    and and_eq bitand bitor compl not not_eq or or_eq xor xor_eq
    signed unsigned auto struct class union enum using typedef typename const volatile static
    extern mutable inline virtual friend return goto sizeof decltype new delete case operator
    template namespace throw co_return co_yield co_await constexpr consteval constinit thread_local
""".split())
_KEYWORDS = _NON_MODULE.union("""
    alignas alignof asm break catch char8_t char16_t char32_t concept
    const_cast continue default do dynamic_cast else explicit export false for if noexcept
    nullptr private protected public register reinterpret_cast requires static_assert static_cast
    switch this true try typeid wchar_t while
""".split())
_MAX_DEPTH = 512
_MAX_OPS = 1_000_000


class _Invalid(Exception):
    def __init__(self, cause: str, line: int):
        self.fact = ErrorFact(cause, line)


class _Cursor:
    """Advance in physical text. Only punctuation needs logical lookahead."""

    def __init__(self, source: str, cpp_raw_strings: bool):
        self.text = source
        self.cpp_raw_strings = cpp_raw_strings
        self.i = 0
        self.line = 1
        self.unmatched = False

    def current(self) -> str:
        while self.text.startswith("\\", self.i) and (m := _SPLICE.match(self.text, self.i)):
            self.i = m.end()
            self.line += 1
        return self.text[self.i:self.i + 1]

    def ident(self, number: bool = False) -> str:
        pattern = _NUMBER if number else _ID
        start = self.i
        last = ""
        while True:
            if m := pattern.match(self.text, self.i) or _UCN.match(self.text, self.i):
                if self.text[self.i] == "\\":
                    self.line += self.text.count("\n", self.i, m.end())
                self.i = m.end()
                last = self.text[self.i - 1]
            ch = self.current()
            if not ch:
                break
            if number and ch in "+-" and last and last in "eEpP":
                self.i += 1
                last = ch
            elif number and ch == "'":
                old = self.i, self.line
                self.i += 1
                self.current()
                if not (_ID.match(self.text, self.i) or _UCN.match(self.text, self.i)):
                    self.i, self.line = old
                    break
                last = ch
            elif not (pattern.match(self.text, self.i) or _UCN.match(self.text, self.i)):
                break
        return _SPLICE.sub("", self.text[start:self.i])

    def quoted(self, header: bool) -> str:
        start, line = self.i, self.line
        end = self.text[start].replace("<", ">")
        self.i += 1
        while True:
            if m := _RUN[end].match(self.text, self.i):
                self.i = m.end()
            ch = self.current()
            if not ch or ch == "\n":
                if header:
                    raise _Invalid("cpp-unterminated-header", line)
                self.unmatched = True
                break  # Recover an ordinary unmatched quote at the logical newline.
            self.i += 1
            if ch == end:
                break
            if ch == "\\" and not header and self.current() not in ("", "\n"):
                self.i += 1
        return _SPLICE.sub("", self.text[start:self.i])

    def raw(self, prefix: str) -> str:
        start = self.i
        match = _RAW.match(self.text, start + 1)
        if not match:
            raise _Invalid("cpp-raw-delimiter", self.line)
        close = ')' + match[1] + '"'
        pos = self.text.find(close, match.end())
        if pos < 0:
            raise _Invalid("cpp-unterminated-raw", self.line)
        self.i = pos + len(close)
        self.line += self.text.count("\n", start, self.i)
        return prefix + self.text[start:self.i]

    def comment(self, kind: str) -> None:
        start, line = self.i, self.line
        self.i += 1
        if kind == "/":
            while (end := self.text.find("\n", self.i)) >= 0:
                j = end - 1
                while j >= self.i and self.text[j] in " \t\v\f":
                    j -= 1
                if j < self.i or self.text[j] != "\\":
                    self.i = end
                    return
                self.i = end + 1
                self.line += 1
            self.i = len(self.text)
        else:
            while m := _BLOCK.search(self.text, self.i):
                self.i = m.start() + 1
                if self.current() == "/":
                    self.i += 1
                    self.line = line + self.text.count("\n", start, self.i)
                    return
            raise _Invalid("cpp-unterminated-comment", line)

    def token(self, ch: str, header: bool) -> str:
        text, start = self.text, self.i
        if ch in "'\"" or (header and ch == "<"):
            return self.quoted(header and ch != "'")
        if "0" <= ch <= "9":
            return self.ident(True)
        ident = _ID.match(text, start)
        if ident or (ch == "\\" and _UCN.match(text, start)):
            if ident and not text.startswith("\\", ident.end()):
                word = ident[0]
                self.i = ident.end()
            else:
                word = self.ident()
            if self.cpp_raw_strings and word in ("R", "u8R", "uR", "UR", "LR") and text.startswith('"', self.i):
                return self.raw(word)
            if word in ("u8", "u", "U", "L") and text.startswith(("'", '"'), self.i):
                return word + self.quoted(False)
            return word
        self.i += 1
        if ch == "." and (digit := self.current()) and "0" <= digit <= "9":
            return "." + self.ident(True)
        if ch == "/" and self.current() in ("/", "*"):
            self.comment(text[self.i])
            return " "
        if ch in "<%#:" and (m := _PUNCT.match(text, start)):
            self.i = m.end()
            self.line += m[0].count("\n")
            return _SPLICE.sub("", m[0])
        return ch


_MODULE_HEAD = re.compile(r"I(?:\.I)*(?::I(?:\.I)*)?I*")
_IMPORT_HEAD = re.compile(r"(?:H|:I(?:\.I)*)I*")


def _valid_head(shape: str, is_import: bool) -> bool:
    return bool(_MODULE_HEAD.fullmatch(shape) or is_import and _IMPORT_HEAD.fullmatch(shape))


def _match_module_head(cur: _Cursor, is_import: bool, label: bool, exported: bool, in_braces: bool) -> bool:
    """Bounded lookahead for identifiers (I), angle headers (H) and macro suffixes."""
    la = _Cursor(cur.text[cur.i:cur.i + 2 * MAX_OPERAND_BYTES], cur.cpp_raw_strings)
    shape = ""
    bol = directive = False
    steps = 0
    while steps < 64:
        ch = la.current()
        if not ch:
            if cur.i + la.i < len(cur.text):
                break
            return _valid_head(shape, is_import)
        if gap := _GAP.match(la.text, la.i):
            if "\n" in gap[0]:
                bol, directive = True, False
                if shape.endswith(("II", "HI")) and _valid_head(shape, is_import):
                    return True  # A suffix can supply the semicolon.
            la.i = gap.end()
            continue
        header = is_import and not shape and not directive
        if header and ch == '"':
            return True
        try:
            token = la.token(ch, header)
        except _Invalid:
            if la.text.startswith("\n", la.i) or cur.i + len(la.text) == len(cur.text):
                return False  # A speculative '<' may be an ordinary comparison.
            break
        if token == " ":
            continue
        if bol and token in ("#", "%:"):
            if _valid_head(shape, is_import):
                return True
            directive = True
        bol = False
        if directive:
            continue
        steps += 1
        # A suffix may take arguments ('(' is in _KEYWORDS) or supply a semicolon.
        if token in _KEYWORDS and shape.endswith(("II", "HI")) and _valid_head(shape, is_import):
            return True
        if token == "(":
            return shape == "I" and (is_import or exported)
        if token == ";" or (token == "[" and shape.endswith("[")) or token == "<:":
            name = shape[:-1] if token == "[" else shape
            return _valid_head(name, is_import)
        if not shape and label and token == ":":
            return False
        if token in (".", ":", "["):
            shape += token
        elif header and ch == "<":
            shape = "H"
        elif token not in _KEYWORDS and not ch.isdigit() and _NAME.fullmatch(token):
            shape += "I"
        else:
            return False
    if shape or not in_braces:
        raise _Invalid("cpp-incomplete-declaration", cur.line)
    return False


@dataclass(slots=True)
class _Operand:
    form: str
    line: int
    offset: int
    flags: int
    parts: list[str] = field(default_factory=list)
    size: int = 0
    literal: str | None = None
    delimiter: str = "none"
    gap: bool = False
    nested: int = 0

    def append(self, token: str) -> None:
        if token == " ":
            self.gap = bool(self.parts)
            return
        if token in ("(", "[", "{", "<%", "<:"):
            self.nested += 1
        elif self.nested and token in (")", "]", "}", "%>", ":>"):
            self.nested -= 1
        elif self.literal is not None and not self.nested and (token[0] in '"<' or token in ("import", "module")):
            self.literal = None
        if not self.parts and token[0] in '"<' and len(token) > 1:
            if len(token) == 2:
                raise _Invalid("invalid-operand", self.line)
            self.literal = token[1:-1]
            self.delimiter = "quote" if token[0] == '"' else "angle"
            if self.form == "cpp-module-import":
                self.form = "cpp-header-unit"
        if len(token) > MAX_OPERAND_BYTES:
            raise _Invalid("layer-operand-cap", self.line)
        self.size += len(token.encode()) + self.gap
        if self.size > MAX_OPERAND_BYTES:
            raise _Invalid("layer-operand-cap", self.line)
        self.parts.append((" " if self.gap else "") + token)
        self.gap = False

    def emit(self, ops: list[CppLayerOp]) -> None:
        value = "".join(self.parts)
        if self.form == "cpp-module-impl" and (not value or re.fullmatch(r": *private", value)):
            return
        if not value:
            raise _Invalid("invalid-operand", self.line)
        if self.literal is None and self.form != "cpp-module-impl":
            name = value.partition("[[")[0].partition("<:<:")[0]
            if self.form != "cpp-module-import" or not _MODULE.fullmatch(name):
                self.flags |= CPP_OP_COMPUTED
        if len(ops) >= _MAX_OPS:
            raise _Invalid("cpp-site-cap", self.line)
        ops.append(CppLayerOp(self.form, self.line, self.offset, self.delimiter, value, self.literal, self.flags))


@dataclass(slots=True)
class _Level:
    depths: tuple[int, int, int]
    boundary: bool
    exported: bool
    prev_tok: str
    optional_entry: tuple[int, int | None] | None
    optional_exit: tuple[int, int | None] | None = None
    low: tuple[int, ...] | None = None
    any_boundary: bool = False
    open_exit: bool = False
    # The introducer offset identifies a single declaration across nested arms.
    contribution: int | None = None
    ended_decl: tuple[int, int | None] | None = None
    seen_else: bool = False
    line: int = 0


def _terminate(declaration: _Operand, crossed: list[_Level], base: bool, ops: list[CppLayerOp]) -> bool:
    """Withhold an empty conditional terminator and remember any asymmetric exit."""
    if crossed:
        # A saved depth minimum means at least one sibling has already ended.
        if any(level.low is not None for level in crossed) or (declaration.parts and not base):
            raise _Invalid("cpp-incomplete-declaration", declaration.line)
        if not declaration.parts:
            for level in crossed:
                level.ended_decl = declaration.line, None
            return False
    index = len(ops)
    declaration.emit(ops)
    for level in crossed:
        # A later sibling invalidates only this declaration, never an include.
        level.ended_decl = declaration.line, index if len(ops) > index else None
    return True


def _reject_ended(ended: tuple[int, int | None], ops: list[CppLayerOp]) -> None:
    line, index = ended
    if index is not None:
        ops.pop(index)
    raise _Invalid("cpp-incomplete-declaration", line)


def _recognize(cur: _Cursor, ops: list[CppLayerOp], *, hlsl: bool = False) -> None:
    bol = boundary = True
    exported = raw_text = pragma = False
    probe = attributes = braces = parens = 0
    levels = []
    prev_tok = ""
    directive = load = declaration = None
    optional_end = None
    text = cur.text
    while cur.i < len(text):
        if text[cur.i] == "\\" and not cur.current():
            break
        line, start = cur.line, cur.i
        ch = text[start]
        if ch == "\n":
            cur.line += 1
            cur.i += 1
            if load:
                load.emit(ops)
            directive = load = None
            raw_text = pragma = False
            bol, probe = True, 0
            if declaration:
                declaration.append(" ")
            continue
        operand = load if directive is not None else declaration
        if ch in " \t\v\f" or (ch >= "\x80" and (ch.isspace() or ch in "\ufeff\u180e")):
            cur.i = _SPACE.match(text, start).end()
            if operand:
                operand.append(" ")
            continue
        if directive is None and not (declaration or attributes or probe or optional_end) and (
            plain := _PLAIN.match(text, start)
        ):
            cur.i, prev_tok = plain.end(), plain[1]
            boundary = prev_tok == ";"
            exported = bol = False
            continue
        if ch in ";{}[]()=+-,:*&|!~^>?" and not (declaration and ch == ":"):
            token = ch
            cur.i += 1
        else:
            header = probe == 2 or (operand is not None and not operand.parts and operand.form != "cpp-module-impl")
            token = cur.token(ch, header)
            if header and ch in '"<':
                # A skipped branch can lex the same text as a comment or string.
                skippable = len(levels) > 1 if directive == "if" else bool(levels) or directive == "elif"
                if skippable:
                    inner = token[1:-1]
                    if (any(x in inner for x in ("/*", "//", '"', "'")) if ch == "<"
                            else (len(inner) - len(inner.rstrip("\\"))) & 1):
                        raise _Invalid("cpp-ambiguous-header", line)
            if raw_text and cur.line != line and "\n" in _SPLICE.sub("", text[start:cur.i]):
                raise _Invalid("cpp-ambiguous-directive", line)
            if token == " ":
                if operand:
                    operand.append(" ")
                continue
            if cur.unmatched and operand:
                raise _Invalid("invalid-operand", line)
            cur.unmatched = False
        if bol and token in ("#", "%:"):
            mark = line, start
            bol, directive, probe = False, "", 0
            continue
        bol = False
        if directive in (None, "if", "elif") or load:
            probe = 2 if probe == 1 and token == "(" else token in _PROBES
        if directive == "":
            directive = token
            raw_text, pragma = token in ("warning", "error"), token == "pragma"
            if token in ("if", "ifdef", "ifndef"):
                if len(levels) >= _MAX_DEPTH:
                    raise _Invalid("cpp-conditional-cap", line)
                levels.append(_Level((braces, parens, attributes), boundary, exported, prev_tok, optional_end,
                                     line=mark[0]))
            elif hlsl and token in ("else", "elif", "elifdef", "elifndef", "endif") and (
                not levels or levels[-1].seen_else and token != "endif"
            ):
                raise _Invalid("hlsl-unbalanced-conditional", line)
            elif levels and token in ("else", "elif", "elifdef", "elifndef", "endif"):
                group = levels[-1]
                depths = braces, parens, attributes
                group.low = depths if group.low is None else tuple(map(min, depths, group.low))
                group.any_boundary |= boundary
                group.open_exit |= prev_tok not in _NON_MODULE and (
                    prev_tok != "export" or group.prev_tok not in _NON_MODULE
                )
                exported = group.exported
                # Keep the union across siblings. Once any arm has supplied
                # tokens, another arm may be empty but cannot extend that head.
                contributed = declaration is not None and group.contribution == declaration.offset
                if contributed:
                    sealed = True
                if token == "endif":
                    levels.pop()
                    if declaration and len(levels) < decl_level:
                        raise _Invalid("cpp-incomplete-declaration", declaration.line)
                    if contributed and len(levels) > decl_level:
                        levels[-1].contribution = group.contribution
                    # Only an unconditional token can discharge an incoming optional terminator.
                    optional_end = group.optional_entry or group.optional_exit or optional_end
                    if not group.seen_else and group.ended_decl:
                        optional_end = group.ended_decl
                    braces, parens, attributes = group.low if group.seen_else else map(min, group.low, group.depths)
                    boundary = group.any_boundary or (not group.seen_else and group.boundary)
                    # With exhaustive, blocked exits the last operator still binds.
                    if boundary or group.open_exit:
                        prev_tok = ""
                    elif not group.seen_else or prev_tok == "export":
                        prev_tok = group.prev_tok
                else:
                    if group.ended_decl:
                        _reject_ended(group.ended_decl, ops)
                    if declaration and len(levels) == decl_level:
                        raise _Invalid("cpp-incomplete-declaration", declaration.line)
                    # A local terminator can reach #endif, but never a sibling arm.
                    group.optional_exit = group.optional_exit or optional_end
                    optional_end = group.optional_entry
                    group.seen_else |= token == "else"
                    braces, parens, attributes = group.depths
                    boundary, prev_tok = group.boundary, group.prev_tok
            elif hlsl and token == "include_with_pragmas":
                load = _Operand("cpp-include", *mark, CPP_OP_CONDITIONAL if levels else 0)
            elif token in _DIRECTIVES:
                load = _Operand(_DIRECTIVES[token], *mark, CPP_OP_CONDITIONAL if levels else 0)
            continue
        if directive is not None:
            if pragma:
                raw_text, pragma = token == "mark", False
            if load:
                load.append(token)
            continue
        if hlsl:
            continue
        if optional_end:
            # The arm without the semicolon can still extend the same name.
            if token in (".", ":", "[", "<:"):
                _reject_ended(optional_end, ops)
            optional_end = None
        if declaration:
            parts = declaration.parts
            nested = declaration.nested
            if token == ";" and not nested:
                if _terminate(declaration, levels[decl_level:], decl_base, ops):
                    declaration, boundary, prev_tok = None, True, token
                continue
            if sealed:
                raise _Invalid("cpp-incomplete-declaration", declaration.line)
            # Ordinary labels, expressions and variable/function declarations.
            cancel = (
                (parts == [":"] and (token == "return" or ch.isdigit() or not _NAME.fullmatch(token)))
                or (not parts and ch in ".(){}[]+-*/,&!|%?")
                or (not nested and token == "(" and len(parts) == 1 and declaration.form == "cpp-module-impl"
                    and not (declaration.flags & CPP_OP_EXPORTED))
                or (not nested and token == "=" and len(parts) < 2 and declaration.literal is None)
            )
            if cancel:
                if len(levels) != decl_level:
                    raise _Invalid("cpp-incomplete-declaration", declaration.line)
                declaration = None
            else:
                if len(levels) == decl_level:
                    decl_base = True
                else:
                    if decl_base:
                        raise _Invalid("cpp-incomplete-declaration", declaration.line)
                    levels[-1].contribution = declaration.offset
                declaration.append(token)
                continue
        if token in ("{", "<%"):
            braces += 1
        elif token in ("}", "%>"):
            braces = max(0, braces - 1)
        elif token == "(":
            parens += 1
        elif token == ")" and parens:
            parens -= 1
        # Delimiter depths can drift across macros. Only the boundary shortcut needs them.
        if token == "export":
            exported = True
        elif token in ("import", "module") and (
            (boundary and not braces and not parens and not attributes)
            or (prev_tok not in _NON_MODULE and _match_module_head(
                cur, token == "import", braces > 0 and prev_tok in ("{", "<%", ";"), exported, braces > 0
            ))
        ):
            form = "cpp-module-import" if token == "import" else "cpp-module-impl"
            flags = CPP_OP_CONDITIONAL if levels else 0
            decl_level = len(levels)
            decl_base = sealed = False
            declaration = _Operand(form, line, start, flags | (CPP_OP_EXPORTED if exported else 0))
            exported = False
        elif attributes:
            attributes += (token == "[") - (token == "]")
        elif (boundary or exported) and token == "[":
            attributes = 1
        else:
            boundary, exported = token in (";", "}", "%>"), False
        prev_tok = token
    if load:
        load.emit(ops)
    if hlsl and levels:
        raise _Invalid("hlsl-unbalanced-conditional", levels[-1].line)
    if declaration and (sealed or declaration.parts != [":"]):
        raise _Invalid("cpp-incomplete-declaration", declaration.line)


def scan_cpp_ops(source: bytes | str, *, dialect: str = "cpp") -> tuple[tuple[CppLayerOp, ...], tuple[ErrorFact, ...]]:
    """Return physical operations and portable errors, withholding incomplete operands."""
    if dialect not in ("c", "cpp", "hlsl"):
        raise ValueError("dialect must be 'c', 'cpp' or 'hlsl'")
    try:
        text = source.decode("utf-8") if isinstance(source, bytes) else source
        if isinstance(source, str) and not source.isascii():
            source.encode()
    except UnicodeError:
        return (), (ErrorFact("invalid-utf8", None),)
    text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if "\0" in text:
        return (), (ErrorFact("nul-byte", None),)
    ops: list[CppLayerOp] = []
    errors = ()
    tri = _TRI.search(text)
    try:
        _recognize(_Cursor(text, cpp_raw_strings=dialect == "cpp"), ops, hlsl=dialect == "hlsl")
    except _Invalid as exc:
        errors = (exc.fact,)
    if tri:
        pos = tri.start()
        index = next((i for i, op in enumerate(ops) if op.offset > pos), len(ops))
        ops.insert(index, CppLayerOp("cpp-include", 1 + text.count("\n", 0, pos), pos, "none",
                                     "trigraph:" + sha256(text.encode()).hexdigest(), None,
                                     CPP_OP_TRIGRAPH_UNCERTAIN))
    return tuple(ops), errors
