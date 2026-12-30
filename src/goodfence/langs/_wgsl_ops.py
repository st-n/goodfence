"""Lexical WGSL declarations and flattened WESL and naga_oil requests."""

from dataclasses import dataclass, replace

from goodfence.langs._cfamily_lex import Tok, lex_cfamily
from goodfence.layer_config import MAX_OPERAND_BYTES
from goodfence.model import BlobOpFact, ErrorFact, Ops

CONDITIONAL = 0x01
UNCERTAIN = 0x02
PUBLIC = 0x10
WILDCARD = 0x20
ATTRIBUTED = 0x40
_ITEMS = {"fn", "struct", "alias", "var", "const", "override"}
_ANCHORS = {"package", "super", "self"}
_EXCLUDED = _ANCHORS | {"_", "as", "import", "else", "private", "public"}


class _Invalid(Exception):
    def __init__(self, cause, token):
        self.error = ErrorFact(cause, token.line)


def _check(value, tok):
    if len(value.encode()) > MAX_OPERAND_BYTES:
        raise _Invalid("layer-operand-cap", tok)
    return value


def _op(tag, tok, name, flags, alias=None):
    spelling = f"{name} as {alias}" if alias else name
    _check(spelling, tok)
    return BlobOpFact(tag, (tok.line, tok.start, spelling, name, alias, flags))


def _ident(tok, oil=False):
    return tok.kind == "IDENT" and tok.raw.isidentifier() and (oil or tok.raw not in _EXCLUDED)


def _imports(tokens, i, flags, oil=False):
    """Parse one statement with a stack of shared path prefixes and a final EOF sentinel."""
    tag = "oil-import" if oil else "wesl-import"
    prefix = []
    groups = []
    leaves = []
    while True:
        base = len(prefix)
        while tokens[i].kind in ("IDENT", "STR") and tokens[i + 1].raw == "::":
            tok = tokens[i]
            anchor = not groups and (
                not prefix and tok.raw in _ANCHORS or tok.raw == "super" and prefix and prefix[-1] == "super"
            )
            if not (anchor or _ident(tok, oil) or oil and not prefix and _quoted(tok)):
                raise _Invalid("invalid-import-path", tok)
            prefix.append(tok.raw)
            i += 2
        leaf = tokens[i]
        if leaf.raw == "{" and (not groups or len(prefix) > base):
            if len(groups) == 64:
                raise _Invalid("wgsl-import-group-cap", leaf)
            groups.append(len(prefix))
            i += 1
            continue

        wildcard = leaf.raw == "*" and bool(prefix)
        if not (wildcard or _ident(leaf, oil) or oil and not prefix and _quoted(leaf)):
            raise _Invalid("invalid-import-item", leaf)
        i += 1
        alias = None
        if tokens[i].raw == "as":
            if wildcard or not _ident(tokens[i + 1], oil):
                raise _Invalid("invalid-import-alias", tokens[i])
            alias = tokens[i + 1].raw
            i += 2
        path = "::".join((*prefix, leaf.raw))
        leaves.append(_op(tag, leaf, path, flags | (WILDCARD if wildcard else 0), alias))
        while groups:
            if tokens[i].raw == ",":
                i += 1
                if tokens[i].raw != "}":
                    del prefix[groups[-1]:]
                    break
            if tokens[i].raw != "}":
                raise _Invalid("invalid-import-group", tokens[i])
            groups.pop()
            i += 1
        else:
            if tokens[i].raw == ";":
                i += 1
            elif not oil:
                raise _Invalid("incomplete-wesl-import", tokens[i])
            if oil and tokens[i].kind != "EOF":
                raise _Invalid("invalid-oil-import", tokens[i])
            return leaves, i


def _quoted(tok):
    if tok.kind != "STR" or len(tok.raw) <= 2 or not tok.raw.endswith('"'):
        return False
    return '"' not in tok.raw[1:-1] and not tok.raw.endswith('\\"')


def _path(tokens, i):
    j = i + 1
    while tokens[j].raw == "::" and tokens[j + 1].kind == "IDENT":
        j += 2
    return "::".join(tokens[k].raw for k in range(i, j, 2)), j


def _inline(tokens, i, ops, flags):
    if tokens[i].kind != "IDENT" or tokens[i + 1].raw != "::":
        return i + 1
    name, end = _path(tokens, i)
    if end == i + 1 or tokens[end].raw == "::":
        raise _Invalid("incomplete-wesl-path", tokens[i])
    ops.append(_op("wesl-use", tokens[i], name, flags & CONDITIONAL))
    return end


def _condition(name, args, tok):
    if name in ("ifdef", "ifndef"):
        if len(args) != 1 or not (_ident(args[0], True) or args[0].kind == "NUM"):
            raise _Invalid("invalid-oil-condition", tok)
        return
    depth = 0
    for part in args:
        depth += (part.raw == "(") - (part.raw == ")")
        if depth < 0 or part.raw in (";", "{", "}"):
            raise _Invalid("invalid-oil-condition", tok)
    if depth or not args or not any(t.kind in ("IDENT", "NUM") for t in args):
        raise _Invalid("invalid-oil-condition", tok)
    if args[-1].kind == "OP" and args[-1].raw != ")":
        raise _Invalid("invalid-oil-condition", tok)


@dataclass
class _Scope:
    """A global compound or local body and the declaration currently being read."""

    global_scope: bool = True
    inherited: int = 0
    fields: str = ""
    nesting: int = 0
    header: str = ""
    attributes: int = 0
    branch: str = ""
    previous: str = ""

    def finish(self):
        self.previous = self.branch
        self.branch = ""
        self.attributes = 0
        self.header = ""


@dataclass
class _Arms:
    """Start each alternative at the same enclosing scope, even for a shared function body."""

    opening: Tok
    entry: _Scope
    base: int
    depth: int
    closed: bool = False
    exit_shape: tuple | None = None


class _Scanner:
    def __init__(self):
        self.declarations = []
        self.ops = []
        self.arms = []
        self.braces = []
        self.scope = _Scope()
        self.depth = 0

    def flags(self):
        return self.scope.inherited | self.scope.attributes | int(bool(self.arms))

    def check_depth(self, tok):
        if self.depth + len(self.arms) + bool(self.scope.branch) > 512:
            raise _Invalid("wgsl-conditional-cap", tok)

    def alternate(self, name, args, tok):
        if not self.arms:
            raise _Invalid("unmatched-oil-condition", tok)
        arm = self.arms[-1]
        shape = len(self.braces), self.depth, self.scope.global_scope, self.scope.fields
        if arm.exit_shape and shape != arm.exit_shape:
            raise _Invalid("inconsistent-oil-branches", tok)
        if name == "endif":
            if args or not arm.closed and len(self.braces) != arm.base:
                raise _Invalid("invalid-oil-endif", tok)
            self.arms.pop()
            return
        if arm.closed:
            raise _Invalid("duplicate-oil-else", tok)
        if name == "elif":
            _condition(name, args, tok)
        elif args:
            if args[0].raw not in ("if", "ifdef", "ifndef"):
                raise _Invalid("invalid-oil-else", tok)
            _condition(args[0].raw, args[1:], tok)
        arm.closed = not args
        arm.exit_shape = shape
        del self.braces[arm.base:]
        self.depth = arm.depth
        self.scope = replace(arm.entry)

    def directive(self, tok):
        # Re-lex only this directive, translating every leaf back into the outer coordinate system.
        body = [
            Tok(t.kind, t.raw, tok.line + t.line - 1, tok.start + t.start, tok.start + t.end)
            for t in lex_cfamily(tok.raw, wgsl=True, shader_numbers=True) if t.kind != "COMMENT"
        ]
        if len(body) < 2 or body[1].kind != "IDENT":
            raise _Invalid("invalid-oil-directive", tok)
        name = body[1].raw
        args = body[2:]
        body.append(Tok("EOF", "", tok.line, tok.end, tok.end))
        flags = self.flags() & CONDITIONAL
        if name == "import":
            leaves, _ = _imports(body, 2, flags, oil=True)
            self.ops.extend(leaves)
            return
        if name == "define_import_path":
            if not args or not _ident(args[0], True):
                raise _Invalid("invalid-oil-provider", tok)
            path, end = _path(body, 2)
            if body[end].raw == ";":
                end += 1
            if body[end].kind != "EOF" or not all(p.isidentifier() for p in path.split("::")):
                raise _Invalid("invalid-oil-provider", tok)
            first = args[0]
            fields = (first.line, first.start, _check(path, first), flags)
            self.declarations.append(BlobOpFact("wg-provider", fields))
            return
        if name in ("if", "ifdef", "ifndef"):
            _condition(name, args, tok)
            self.arms.append(_Arms(tok, replace(self.scope), len(self.braces), self.depth))
            self.check_depth(tok)
        elif name in ("else", "elif", "endif"):
            self.alternate(name, args, tok)
        # Keep qualified paths in expressions and macro bodies without substituting macros.
        i = 2
        while i < len(body) - 1:
            i = _inline(body, i, self.ops, flags)

    def attribute(self, tokens, i):
        tok = tokens[i]
        if tokens[i + 1].kind != "IDENT":
            raise _Invalid("invalid-wesl-attribute", tok)
        if tokens[i + 2].raw == "::":
            return _inline(tokens, i + 1, self.ops, self.flags())
        name = tokens[i + 1].raw
        i += 2
        scope = self.scope
        scope.attributes |= ATTRIBUTED
        arguments = tokens[i].raw == "("
        if name in ("if", "elif", "else"):
            if (scope.branch or arguments != (name != "else")
                    or name != "if" and scope.global_scope and scope.previous not in ("if", "elif")):
                raise _Invalid("invalid-wesl-condition", tok)
            scope.branch = name
            scope.attributes |= CONDITIONAL
            self.check_depth(tok)
        if not arguments:
            return i
        if name in ("if", "elif") and tokens[i + 1].raw == ")":
            raise _Invalid("invalid-wesl-condition", tok)
        depth = 1
        i += 1
        while depth:
            raw = tokens[i].raw
            if tokens[i].kind == "PREPROC":
                self.directive(tokens[i])
            if raw in ("", ";", "{", "}"):
                raise _Invalid("invalid-wesl-attribute", tok)
            depth += (raw == "(") - (raw == ")")
            i = _inline(tokens, i, self.ops, self.flags())
        return i

    def item(self, tokens, i):
        tok = tokens[i]
        j = i + 1
        if tok.raw == "var" and tokens[j].raw == "<":
            while tokens[j].raw not in ("", ";", "{", "}", ">"):
                j += 1
            if tokens[j].raw != ">":
                raise _Invalid("invalid-wgsl-var", tok)
            j += 1
        item = tokens[j]
        if item.kind != "IDENT":
            raise _Invalid("invalid-wgsl-item", tok)
        fields = (item.line, item.start, _check(item.raw, item), self.flags())
        self.declarations.append(BlobOpFact("wg-item", fields))
        self.scope.header = tok.raw

    def enter(self, tok):
        scope = self.scope
        self.braces.append((tok, scope))
        self.depth += bool(scope.branch)
        fields = ")" if tok.raw == "(" else "}" if scope.header == "struct" else ""
        self.scope = _Scope(scope.global_scope and not scope.header, scope.inherited | scope.attributes, fields)

    def leave(self, tok):
        if not self.braces or self.arms and len(self.braces) <= self.arms[-1].base:
            raise _Invalid("unmatched-wesl-brace", tok)
        if self.scope.fields and tok.raw != self.scope.fields or self.scope.branch and not self.scope.fields:
            raise _Invalid("incomplete-wesl-declaration", tok)
        _, self.scope = self.braces.pop()
        self.depth -= bool(self.scope.branch)
        if tok.raw == "}":
            self.scope.finish()
        else:
            self.scope.header = "return"

    def scan(self, tokens):
        i = 0
        while i < len(tokens) - 1:
            tok = tokens[i]
            raw = tok.raw
            scope = self.scope
            if tok.kind == "PREPROC":
                self.directive(tok)
            elif raw == "@":
                i = self.attribute(tokens, i)
                continue
            elif raw == "{" or raw == "(" and scope.header == "fn":
                self.enter(tok)
            elif scope.fields and raw in ("(", "<"):
                scope.nesting += 1
            elif scope.fields and scope.nesting and raw in (")", ">", ">>"):
                scope.nesting = max(0, scope.nesting - len(raw))
            elif raw == "}" or raw == ")" and scope.fields == ")":
                self.leave(tok)
            elif raw == ";" or raw == "," and scope.fields and not scope.nesting:
                scope.finish()
            elif tok.kind == "IDENT" and tokens[i + 1].raw == "::":
                i = _inline(tokens, i, self.ops, self.flags())
                continue
            elif raw == "import":
                if not scope.global_scope or scope.header:
                    raise _Invalid("invalid-wesl-import", tok)
                visibility = PUBLIC if i and tokens[i - 1].raw == "public" else 0
                leaves, i = _imports(tokens, i + 1, self.flags() | visibility)
                self.ops.extend(leaves)
                scope.finish()
                continue
            elif raw in _ITEMS and scope.global_scope and not scope.header:
                self.item(tokens, i)
            i += 1
        if self.arms:
            raise _Invalid("unterminated-oil-condition", self.arms[-1].opening)
        if self.braces:
            raise _Invalid("unterminated-wesl-brace", self.braces[-1][0])
        if self.scope.branch:
            raise _Invalid("incomplete-wesl-condition", tokens[-1])


def wgsl_ops(src: str, tokens: list[Tok]) -> Ops:
    scanner = _Scanner()
    stream = [t for t in tokens if t.kind != "COMMENT"]
    stream.append(Tok("EOF", "", 1 + src.count("\n"), len(src), len(src)))
    errors = ()
    try:
        scanner.scan(stream)
    except _Invalid as exc:
        errors = (exc.error,)
    return tuple(scanner.declarations), tuple(scanner.ops), errors
