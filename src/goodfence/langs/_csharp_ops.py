"""Lexical C# dependencies for the layer cache, independent of structural branch selection."""

from __future__ import annotations

from collections import defaultdict
from itertools import accumulate
import re
from unicodedata import category

from goodfence.cache_fields import validate_fields
from goodfence.langs._cfamily_expr import delim_ends
from goodfence.langs._cfamily_lex import Tok, lex_cfamily
from goodfence.layer_config import MAX_OPERAND_BYTES
from goodfence.model import BlobFacts, BlobOpFact, ErrorFact

_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))")
_RESERVED = frozenset("""
    abstract as base break case catch checked class const continue default delegate do else enum event
    explicit extern false finally fixed for foreach goto if implicit in interface internal is lock namespace
    new null operator out override params private protected public readonly ref return sealed sizeof stackalloc
    static struct switch this throw true try typeof unchecked unsafe using virtual volatile while
""".split())
_MODIFIERS = frozenset("""
    public private internal protected static readonly const volatile unsafe ref scoped required new
    params in out this using await
""".split())
_QUERY = frozenset("from in select where orderby group by into join on equals let ascending descending".split())
_ASSIGN = (">>>=", ">>=", "<<=", "??=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "=")
_BINARY = frozenset("+ - * / % & | ^ == != < ?? .. && ||".split()).union(_ASSIGN)
_PREFIX = _BINARY | {"=>", "!", "~", "++", "--", "return", "throw", "await", "when"}
_FOLLOW = _BINARY | {";", ",", ")", "]", "}", ":", "=>", ".", "?.", "->", "++", "--", "as", "is", "switch", ">"}
_LITERALS = ("NUM", "STR", "CHAR")
_OPERANDS = ("IDENT", *_LITERALS)
_VALUES = ("call", "index", "header", "init", "value")
_TYPES = ("class", "struct", "record", "interface", "enum", "delegate")
_END = Tok("END", "", 0, 0, 0)
_CONDITIONAL = 0x01
_UNCERTAIN = 0x02
_GLOBAL_USING = 0x04
_ABSOLUTE = 0x08
_EDITOR = 0x80


def _decode(raw):
    def replace(match):
        code = int(match[1] or match[2], 16)
        return chr(code) if code <= 0x10FFFF else "\ufffd"

    value = _ESCAPE.sub(replace, raw.removeprefix("@"))
    if value.isascii():
        return value if value.isidentifier() else ""
    if not value or not (value[0] == "_" or category(value[0]) in ("Lu", "Ll", "Lt", "Lm", "Lo", "Nl")):
        return ""
    if any(category(c) not in ("Lu", "Ll", "Lt", "Lm", "Lo", "Nl", "Mn", "Mc", "Nd", "Pc", "Cf") for c in value):
        return ""
    return "".join(c for c in value if category(c) != "Cf")


def _tokens(src):
    # Preserve physical offsets even for C# logical line breaks other than LF.
    text = re.sub(r"[\x85\u2028\u2029]", "\n", src)
    text = re.sub(r"[^\S\n]", " ", text)
    holes = []
    tokens = lex_cfamily(text, csharp_strings=True, preproc_lines=True, template_expressions=holes,
                         multi_ops=("::", "?.", "=>", "==", "!=", "..", "->", "++", "--", "&&", "||",
                                    *_ASSIGN, "??"))
    # Zero-width delimiters isolate adjacent holes and keep their tokens in the enclosing lexical scope.
    for hole in holes:
        if hole:
            first, last = hole[0], hole[-1]
            tokens.append(Tok("OP", "(", first.line, first.start, first.start))
            tokens.extend(hole)
            tokens.append(Tok("OP", ")", last.line, last.end, last.end))
    if holes:
        tokens.sort(key=lambda t: t.start)
    line = 1
    previous = i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if tok.kind == "COMMENT":
            continue
        line += src.count("\n", previous, tok.start)
        previous = tok.start
        raw, end = tok.raw, tok.end
        if tok.kind == "IDENT" or raw in ("@", "\\") or category(raw[:1] or " ") == "Nl":
            # The common lexer splits @, Unicode escapes and combining marks.
            while i < len(tokens) and tokens[i].start == end:
                part = tokens[i]
                if part.kind != "IDENT" and part.raw != "\\" and category(part.raw[:1] or " ") not in (
                    "Mn", "Mc", "Nl", "Pc", "Cf",
                ):
                    break
                end = part.end
                i += 1
            yield Tok("IDENT", src[tok.start:end], line, tok.start, end)
        else:
            yield Tok(tok.kind, raw, line, tok.start, end)


def _editor(expr):
    depth, found, need_term = 0, False, True
    for word in re.findall(r"&&|\w+|\S", expr):
        if need_term and word == "(":
            depth += 1
        elif need_term and word.isidentifier() and word not in ("true", "false"):
            found |= word == "UNITY_EDITOR"
            need_term = False
        elif not need_term and word == ")" and depth:
            depth -= 1
        elif not need_term and word == "&&":
            need_term = True
        else:
            return False
    return found and not depth and not need_term


class _ConditionalCap(Exception):
    def __init__(self, line):
        self.error = ErrorFact("cs-conditional-cap", line)


def _conditions(tokens, errors):
    """Mark whole group intervals only after observing their final sibling and file-wide overrides."""
    flags, delta = [], [0] * len(tokens)
    stack, directives, disabled = [], {}, False
    for i, tok in enumerate(tokens):
        flags.append(_CONDITIONAL if stack else 0)
        if tok.kind != "PREPROC" or not (match := re.match(r"#\s*(\w+)(.*)", tok.raw.partition("//")[0])):
            continue
        kind, arg = match[1], match[2].strip()
        directives[i] = kind
        if kind in ("define", "undef"):
            disabled |= _decode(arg.partition("/*")[0].strip()) == "UNITY_EDITOR"
        elif kind == "if":
            if len(stack) == 512:
                raise _ConditionalCap(tok.line)
            stack.append((i, _editor(arg), False))
        elif kind in ("else", "elif", "endif"):
            if not stack:
                errors.append(ErrorFact("cs-unmatched-conditional", tok.line))
                continue
            start, proof, had_else = stack.pop()
            if kind == "endif":
                if proof:
                    delta[start] += 1
                    delta[i] -= 1
            else:
                if had_else:
                    errors.append(ErrorFact("cs-unmatched-conditional", tok.line))
                stack.append((start, False, kind == "else"))
    if stack:
        errors.append(ErrorFact("cs-open-conditional", tokens[stack[0][0]].line))
    if not disabled:
        for i, active in enumerate(accumulate(delta)):
            if active and flags[i]:
                flags[i] |= _EDITOR
    return flags, directives


def _join(prefix, name):
    if len(prefix) > MAX_OPERAND_BYTES:
        return prefix  # Keep the failure sticky without growing an already invalid scope.
    return f"{prefix}.{name}" if prefix else name


class _Scan:
    """Index delimiters, then scopes and binding intervals, before emitting relative chains."""

    def __init__(self, src):
        self.src = src
        self.lines = src.count("\n") + 1
        self.errors = []
        self.declarations = []
        self.ops = []
        self.t = list(_tokens(src))
        self.n = len(self.t)
        # Empty lookahead tokens cannot match a keyword, an identifier, or punctuation.
        self.t.extend([_END] * 4)
        self.flags, self.directives = _conditions(self.t, self.errors)
        self.r = ["#" if t.kind == "PREPROC" else t.raw for t in self.t]
        self.names = []
        for t in self.t:
            name = _decode(t.raw) if t.kind == "IDENT" else ""
            if t.kind == "IDENT" and not name:
                self.errors.append(ErrorFact("cs-invalid-identifier", t.line))
            self.names.append(name if t.raw not in _RESERVED else "")
        self.ends = delim_ends(self.t)
        self.parent = []
        self.generic = []
        self.context = []
        self.types = {}
        self.type_heads = set()
        self.bindings = defaultdict(list)
        self.skip = set()
        self.role = {}
        self.created = set()
        self.pointers = set()
        self.guards = set()
        self.pattern = set()
        self.queries = set()
        self.conditional = set()
        self._groups()

    def _groups(self):
        r, stack, angles = self.r, [], []
        for i, raw in enumerate(r):
            while stack and self.ends[stack[-1]] <= i:
                stack.pop()
            self.parent.append(stack[-1] if stack else -1)
            if self.ends[i] > i:
                stack.append(i)
            if raw == "<":
                angles.append(i)
            elif raw == ">" and angles and self.parent[angles[-1]] == self.parent[i]:
                opening = angles.pop()
                if self.t[i + 1].kind in _LITERALS or r[i + 1] in ("true", "false", "null", "+", "-", "="):
                    continue
                if angles or r[i + 1] != ">":
                    self.ends[opening] = i
            elif raw in (")", "]"):
                while angles and self.parent[angles[-1]] > self.parent[i]:
                    angles.pop()
            elif not self.names[i] and raw not in (".", "::", ",", "?", "*", "(", "[", "ref", "in", "out", "delegate"):
                angles.clear()
        self.opening = {end: i for i, end in enumerate(self.ends) if end >= 0}
        self.contexts()
        # Share suffix scans between nested lambda bodies and between overlapping declaration headers.
        self.value_end = list(range(self.n + 1))
        self.header_end = self.value_end.copy()
        self.suffix_end = self.value_end.copy()
        for i in range(self.n - 1, -1, -1):
            after = max(i, self.ends[i]) + 1
            if self.r[i] in ("?", "*") or (self.r[i] == "[" and self.ends[i] > i):
                self.suffix_end[i] = self.suffix_end[after]
            if self.r[i] not in (",", ";", ")", "]", "}") or i in self.queries:
                self.value_end[i] = self.value_end[after]
            if self.r[i] not in ("{", ";", "}"):
                self.header_end[i] = self.header_end[after]

    def emit(self, tag, i, *args):
        tok = self.t[i]
        row = (tok.line, tok.start, *args)
        decl = tag in ("cs-ns", "cs-type")
        try:
            validate_fields(tag, row, self.lines, len(self.src), "decl" if decl else "layer")
        except ValueError:
            self.errors.append(ErrorFact("cs-invalid-operand", tok.line))
            return
        (self.declarations if decl else self.ops).append(BlobOpFact(tag, row))

    def spelling(self, start, end):
        begin, finish = self.t[start].start, self.t[end - 1].end
        return self.src[begin:finish] if finish - begin <= MAX_OPERAND_BYTES else ""

    def chain(self, i, *, consume=False):
        """Advance over outer components only. Generic argument expressions get their own visits."""
        absolute = self.r[i] == "global" and self.r[i + 1] == "::"
        if absolute:
            i += 2
        parts = []
        while self.names[i]:
            if consume:
                self.skip.add(i)
            parts.append(self.names[i])
            i += 1
            if self.r[i] == "<" and self.ends[i] > i:
                i = self.ends[i] + 1
            if self.r[i] != "." or not self.names[i + 1]:
                break
            i += 1
        return ".".join(parts), i, _ABSOLUTE if absolute else 0

    def directive(self, i, context):
        r = self.r
        global_using = r[i - 1] == "global"
        site = i - int(global_using)
        j = i + 1
        if r[j] == "(" or r[i - 1] == "await":
            return
        static = r[j] == "static"
        j += int(static)
        j += int(r[j] == "unsafe")
        alias = bool(self.names[j] and r[j + 1] == "=")
        start = j + 2 * alias
        target, end, bits = self.chain(start)
        k = self.suffix_end[end]
        if not static and not alias and self.names[k] and r[k + 1] == "=":
            return  # Resource declaration. Visit its type and initializer normally.
        stop = end
        while stop < self.n and r[stop] not in (";", "{", "}", "#", "using"):
            stop += 1
        if r[stop] != ";" or start >= stop or not self.complete_target(start, stop):
            self.errors.append(ErrorFact("cs-incomplete-using", self.t[i].line))
            return
        if not target or stop != end:
            if r[start] != "(" and r[start] != "delegate" and r[end] not in ("[", "?", "*", "::"):
                self.errors.append(ErrorFact("cs-invalid-using", self.t[i].line))
                return
            bits |= _UNCERTAIN
            target = None
        self.chain(start, consume=True)
        self.skip.update(range(j, start + 1))
        tag = "cs-alias" if alias else "cs-static" if static else "cs-import"
        operand = self.spelling(j, stop)
        flags = self.flags[site] | bits | (_GLOBAL_USING if global_using else 0)
        self.emit(tag, site, operand, target if target != operand else None, context + "0", flags)

    def complete_target(self, start, stop):
        r = self.r
        return not any(
            r[k] in ("..", "=", "#") or self.t[k].kind == "IDENT" and not _decode(r[k])
            or r[k] in ("<", "[", "(") and not k < self.ends[k] < stop
            or r[k] in (".", "::") and not self.names[k + 1]
            or r[k] in ("<", ",") and r[k + 1] in (">", ";")
            for k in range(start, stop)
        )

    def declaration(self, i, prefix):
        r = self.r
        kind = r[i]
        j = i + 1
        if kind == "delegate":
            if r[j] in ("{", "*"):
                return
            while r[j] in ("ref", "readonly"):
                j += 1
            if r[j] == "(":
                j = self.ends[j] + 1
                if not j or not self.names[j]:
                    return  # Anonymous delegate
            else:
                _, j, _ = self.chain(j)
            j = self.suffix_end[j]
        elif kind == "record":
            j += int(r[j] in ("class", "struct"))
            if not self.names[j] and j == i + 1 and r[j] != "{":
                return  # Contextual keyword, also valid as an ordinary identifier.
            if self.names[j] and r[j + 1] not in ("{", ";", "(", "<", ":", "where", "#"):
                return
        elif r[i - 1] in ("record", ":", ","):
            return
        if not self.names[j]:
            self.errors.append(ErrorFact("cs-invalid-type", self.t[i].line))
            return
        name = _join(prefix, self.names[j])
        self.emit("cs-type", i, name, self.flags[i])
        if kind == "delegate":
            return
        self.type_list(j + 1)
        j = self.header_end[j + 1]
        if r[j] == "{":
            self.types[j] = name

    def type_list(self, i):
        # Only the heads of bases and constraints require types. Constructor arguments can use values.
        r = self.r
        for opening in ("<", "("):
            if r[i] == opening and self.ends[i] > i:
                i = self.ends[i] + 1
        separator = ":"
        while r[i] == separator:
            separator = ","
            i += 1
            if r[i] in ("class", "struct"):
                i += 1
            else:
                self.type_heads.add(i)
                _, i, _ = self.chain(i)
            i += int(r[i] == "?")
            if r[i] == "(" and self.ends[i] > i:
                i = self.ends[i] + 1

    def scopes(self):
        # Keep the type prefix for declarations separate from the namespace lookup context.
        ns, scope, prefix, owner = "", "", "", -1
        # Persistent stack lets each sibling arm start in its enclosing scope, even with file-scoped namespaces.
        stack, branches, namespaces, context = (), [], {}, "#0#"
        for i in range(self.n):
            raw = self.r[i]
            self.context.append((context, owner))
            if raw == "#":
                kind = self.directives.get(i)
                if kind == "if":
                    branches.append((ns, scope, context, prefix, owner, stack))
                elif branches and kind in ("elif", "else", "endif"):
                    ns, scope, context, prefix, owner, stack = branches.pop() if kind == "endif" else branches[-1]
            elif raw == "namespace":
                name, j, bits = self.chain(i + 1, consume=True)
                if not name or bits or self.r[j] not in ("{", ";") or "<" in self.r[i + 1:j]:
                    self.errors.append(ErrorFact("cs-invalid-namespace", self.t[i].line))
                    continue
                full = _join(ns, name)
                self.emit("cs-ns", i, full, self.flags[i])
                namespaces[j] = full, _join(scope, str(self.t[i].start + 1))
            elif raw in _TYPES and i not in self.skip:
                self.declaration(i, prefix)
            elif raw == "where" and self.names[i + 1] and self.r[i + 2] == ":":
                self.type_list(i + 2)
            elif raw == "using":
                self.directive(i, context)
            elif raw == "{":
                stack = ns, scope, context, prefix, owner, stack
                if i in self.types:
                    prefix, owner = self.types[i], i
            elif raw == "}" and stack:
                ns, scope, context, prefix, owner, stack = stack
            if i in namespaces:
                ns, scope = namespaces[i]
                context = f"{ns}#{scope}#"
                prefix = ns

    def bind(self, name, start, stop):
        if start < stop and not self.flags[name]:
            owner = self.context[start][1]
            self.bindings[start].append((self.names[name], stop, owner, self.t[name].start + 1))

    def typed_name(self, i):
        r = self.r
        while r[i] == "[" and self.ends[i] > i:
            i = self.ends[i] + 1
        while r[i] in _MODIFIERS:
            i += 1
        if not self.names[i] or r[i] == "yield":
            return -1
        _, j, _ = self.chain(i)
        j = self.suffix_end[j]
        return j if self.names[j] else -1

    def variables(self, i):
        r = self.r
        parent = self.parent[i]
        if self.flags[i] or parent != -1 and (r[parent] != "{" or self.flags[parent]):
            return
        j = self.typed_name(i)
        stop = self.ends[parent] if parent != -1 else self.n
        while 0 <= j < stop and self.names[j] and r[j + 1] in ("=", ";", ","):
            k = self.value_end[j + 1]
            if k >= stop or r[k] not in (",", ";"):
                return
            self.bind(j, parent + 1 if parent in self.types else j + 1, stop)
            if r[k] == ";":
                break
            j = k + 1

    def parameters(self, opening):
        r = self.r
        close = self.ends[opening]
        if close < 0 or self.flags[opening]:
            return
        body = close + 1
        initializer = r[body] == ":" and r[body + 1] in ("base", "this") and r[body + 2] == "("
        if initializer:
            body = self.ends[body + 2] + 1
        if r[body] == "where":
            while body < self.n and r[body] not in ("{", "=>", ";", "}", "#"):
                body += 1
        if r[body] not in ("{", "=>") or r[opening - 1] in ("if", "while", "switch", "lock"):
            return
        start = close + 2 if initializer else body + 1
        stop = self.ends[body] if r[body] == "{" else self.value_end[body + 1]
        i = opening + 1
        while i < close:
            j = self.typed_name(i)
            if j < 0 and r[body] == "=>" and self.names[i]:
                j = i
            if j >= 0 and r[j + 1] in (",", ")", "=", "in"):
                self.bind(j, start, stop)
            i = self.value_end[i] + 1

    def shadows(self):
        for i in range(self.n):
            if self.r[i] == "(":
                self.parameters(i)
            elif (self.names[i] and self.r[i + 1] == "=>"
                  and self.r[i - 1] in ("=", "(", ",", "return", "async", "=>")):
                if self.r[i - 1] == "," and self.r[self.parent[i]] != "(":
                    continue
                body = i + 2
                stop = self.ends[body] if self.r[body] == "{" else self.value_end[body]
                self.bind(i, body, stop)
            elif not i or self.r[i - 1] in ("{", "}", ";", "#"):
                self.variables(i)

    def contexts(self):
        # Each delimiter owns its pending conditions, query clauses and pattern boundaries.
        r = self.r
        pending = defaultdict(list)
        until, pattern, query, expression = -1, set(), {}, set()
        for i, raw in enumerate(r):
            parent = self.parent[i]
            if raw == "<":
                until = max(until, self.ends[i])
            if i < until:
                continue
            if raw in ("new", "stackalloc"):
                name, j, _ = self.chain(i + 1)
                if not name and r[j] == "(" and self.ends[j] > j and r[self.ends[j] + 1] in ("[", "?", "("):
                    j = self.ends[j] + 1
                self.created.add(j + int(r[j] == "?"))
            elif raw == "[" and r[i - 1] == "]" and self.opening.get(i - 1) in self.created:
                self.created.add(i)  # Carry array creation across jagged ranks.
            elif raw == "{":
                new = i in self.created or self.opening.get(i - 1) in self.created
                init = new or r[i - 1] in ("=", "with") or self.role.get(parent) == "init"
                self.role[i] = "init" if init else "block"
            elif raw == "?" and r[i + 1] != "[":
                if parent in expression or r[parent] in ("(", "[") or self.role.get(parent) == "init":
                    pending[parent].append(i)
            elif raw == ":" and pending.get(parent):
                self.conditional.update((pending[parent].pop(), i))
            elif raw == ";":
                pending.pop(parent, None)
            if raw == "from" and self.names[i + 1] and r[i + 2] == "in":
                query[parent] = raw
            if raw == ";" or raw == "," and query.get(parent) != "orderby":
                query.pop(parent, None)
            elif parent in query and (raw in _QUERY or raw == ",") and r[i - 1] != ".":
                self.queries.add(i)
                if raw not in (",", "ascending", "descending"):
                    query[parent] = raw
            arm = r[parent] == "{" and r[parent - 1] == "switch"
            if raw in ("is", "case") or arm and r[i - 1] in ("{", ","):
                pattern.add(parent)
            elif raw in ("when", "=>", ":", ";", ",", "&&", "||", "&", "|", "==", "!=", "?") or i in self.queries:
                if raw == "=>" and arm and parent not in pattern and parent not in expression:
                    self.guards.add(i)
                pattern.discard(parent)
            if parent in pattern or parent in self.pattern:
                self.pattern.add(i)
            if raw == ";" or (raw == "," and arm):
                expression.discard(parent)
            elif raw in _ASSIGN and r[i - 1] not in ("operator", "checked") or raw in ("=>", "return", "throw"):
                expression.add(parent)
            elif raw == "*" and parent not in expression:
                self.pointers.add(i)

    def statement_start(self, i):
        r, parent = self.r, self.parent[i]
        if self.role.get(parent) == "for":
            return r[i - 1] in ("(", ",")
        if parent != -1 and self.role.get(parent) != "block":
            return False
        return r[i - 1] in ("", "{", "}", ";", "#", "else", "do", ":") or (
            r[i - 1] == ")" and self.role.get(self.opening.get(i - 1)) in ("header", "for", "foreach")
        )

    def expression_start(self, i):
        r, prev = self.r, self.r[i - 1]
        role = self.role.get(self.parent[i])
        if i - 1 in self.conditional or i - 1 in self.queries or self.role.get(self.opening.get(i - 1)) == "cast":
            return True
        if prev in ("ref", "out", "in"):
            return role == "call" or (prev == "in" and role == "foreach") or (
                prev == "ref" and r[i - 2] in ("=", "return", "=>"))
        if prev == "*":
            return role in _VALUES or role == "for" or i - 1 not in self.pointers
        if prev in ("(", "[", "{", ",", ":"):
            return role in _VALUES
        return prev in _PREFIX or (prev == ">" and i - 1 not in self.opening) or (prev == ";" and role == "for")

    def value_tail(self, end, *, grouped=False):
        r = self.r
        while r[end] == "!":
            end += 1
        if r[end] in ("(", "[") and r[end - 1] == "!":
            return not grouped or r[end] == "["
        if r[end] == "*":
            j = self.suffix_end[end]
            if r[j] == "(":
                return self.ends[j] > j and r[self.ends[j] + 1] != "=>"
            return self.t[j].kind in _OPERANDS or r[j] in ("+", "-", "!", "~", "&")
        if r[end] == "?" and r[end + 1] == "[":
            return r[end + 2] not in ("]", ",")
        return r[end] in _FOLLOW or end in self.conditional or end in self.queries or r[end:end + 2] == ["with", "{"]

    def receiver(self, i):
        r, j = self.r, i - 1
        while True:
            while r[j] == "!":
                j -= 1
            if r[j] == ">" and j in self.opening:
                j = self.opening[j] - 1
            if not self.names[j] or r[j - 1] != ".":
                break
            j -= 2
        if r[j] in (")", "]"):
            opening = self.opening.get(j, -1)
            type_operator = r[j] == ")" and r[opening - 1] in ("typeof", "default", "sizeof")
            return type_operator or self.role.get(opening) in _VALUES
        if self.t[j].kind in _LITERALS or r[j] == "base" or r[j - 1] in ("?.", "->", "::"):
            return True
        return ((self.names[j] or r[j] == "this") and r[j] not in ("nameof", "await") and j not in self.queries
                and (self.expression_start(j) or self.statement_start(j)))

    def group_role(self, i, close):
        r, prev, after = self.r, self.r[i - 1], self.r[close + 1]
        if r[i] == "(":
            if prev in ("for", "foreach"):
                return prev
            if i in self.created or prev in ("base", "this") and r[i - 2] == ":":
                return "call"
            if prev in ("if", "while", "using", "switch", "lock") or prev == "when" and after == "{":
                return "header"
            if prev in ("checked", "unchecked") or self.t[i].start == self.t[i].end:
                return "value"
        elif r[i + 1] in ("]", ","):
            return "type"
        elif prev == "?" or i in self.created:
            return "index"
        if (after == "=>" and close + 1 not in self.guards) or (after == ":" and r[close + 2] in ("base", "this")):
            return "params"
        if self.receiver(i):
            if after in ("(", "[") or self.value_tail(close + 1):
                return "call" if r[i] == "(" else "index"
            return "params"
        if self.expression_start(i) or r[i] == "(" and self.statement_start(i):
            if self.value_tail(close + 1, grouped=True):
                return "value"
            operand = self.t[close + 1].kind in _OPERANDS or after in ("(", "!", "~")
            if r[i] == "(" and operand and self.value_end[i + 1] == close:
                return "cast"
        return "type"

    def expressions(self):
        r, until = self.r, -1
        for i, raw in enumerate(r):
            close = self.ends[i]
            if raw == "<" and i >= until and close > i:
                # In a call, (a < b, c > d) cannot declare a parameter of generic type.
                if self.role.get(self.parent[i]) == "call" and r[i - 2] in ("(", ",") and self.names[close + 1]:
                    self.ends[i] = -1
                    del self.opening[close]
                else:
                    until = close
            self.generic.append(i < until)
            if raw in ("(", "[") and close > i and i >= until and i not in self.pattern:
                self.role[i] = self.group_role(i, close)

    def value_position(self, i, end):
        """Only a proven expression slot and compatible continuation can hide a dependency."""
        r = self.r
        if self.generic[i] or i in self.type_heads or i in self.pattern:
            return False
        tail = self.role.get(end) in ("call", "index") if r[end] in ("(", "[") else self.value_tail(end)
        if not tail or r[i - 1] == "out" and r[end] == "*":
            return False
        if self.expression_start(i):
            return True
        if self.statement_start(i):
            return r[end] in _ASSIGN or r[end] in ("(", "[", "?.", "->", "++", "--", "!") or (
                r[end] == "?" and r[end + 1] == "[")
        return False

    def qualified(self):
        active = defaultdict(list)
        seen = set()
        for i in range(self.n):
            for name, stop, owner, offset in self.bindings.get(i, ()):
                active[name].append((stop, owner, offset))
            if (not self.names[i] or i in self.skip or self.r[i - 1] in (".", "?.", "::", "->")
                    or self.r[i + 1] not in (".", "<", "::")):
                continue
            target, end, bits = self.chain(i)
            if not target:
                self.errors.append(ErrorFact("cs-incomplete-qualified", self.t[i].line))
                continue
            if not bits and "." not in target:
                continue
            context, owner = self.context[i]
            shadow = 0
            if not bits and (stack := active.get(self.names[i])) and self.value_position(i, end):
                while stack and stack[-1][0] <= i:
                    stack.pop()
                if stack and stack[-1][1] == owner:
                    shadow = stack[-1][2]
            context += str(shadow)
            flags = self.flags[i] | bits
            if not bits:
                key = target, context, flags
                if key in seen:
                    continue
                seen.add(key)
            operand = self.spelling(i, end)
            self.emit("cs-qualified", i, operand, target if target != operand else None, context, flags)


def csharp_facts(src: str) -> BlobFacts:
    """Return dependency-only facts. No path, policy or assembly knowledge enters this pass."""
    try:
        scan = _Scan(src)
    except _ConditionalCap as exc:
        return BlobFacts(0, 0, False, (), (), (), (), (), (exc.error,))
    scan.scopes()
    scan.shadows()
    scan.expressions()
    scan.qualified()
    scan.ops.sort(key=lambda op: op.args[1])
    scan.errors.sort(key=lambda error: error.line_or_none)
    return BlobFacts(0, 0, False, (), (), tuple(scan.declarations), (), tuple(scan.ops), tuple(scan.errors))
