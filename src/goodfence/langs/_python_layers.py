"""Python dependency extraction and snapshot-local module resolution."""

from __future__ import annotations

import ast
import io
import posixpath
import re
import tokenize
from collections import defaultdict
from dataclasses import dataclass, field

from goodfence.langs._manifests import (
    LOCAL_UNKNOWN_PATH, UNKNOWN, compact_json, emit, external_candidate, guarded, path_candidate, snapshot_paths, source_rules,
)
from goodfence.model import (
    BlobOpFact, ErrorFact, LayerInputError, PY_INIT_NA, PY_INIT_UNKNOWN, py_init_known,
)


_FSTR_OPEN = frozenset(getattr(tokenize, n) for n in ("FSTRING_START", "TSTRING_START") if hasattr(tokenize, n))
_FSTR_CLOSE = frozenset(getattr(tokenize, n) for n in ("FSTRING_END", "TSTRING_END") if hasattr(tokenize, n))
_PY_TOP = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PY_LOADER = "importlib.import_module"
_PY_BUILTIN = "__import__"
_FSTR_PREFIX = re.compile(r"""\b(?:f|fr|rf)['"]""", re.IGNORECASE)
_CALL_TRIVIA = re.compile(r"(?:[\s)]|\\\n|#[^\n]*)*")
_OPERAND_TRIVIA = re.compile(r"(?:[ \t\f\n]+|\\\n|#[^\n]*)+")
_OPERAND_QUOTE = re.compile(r"""(?:br|rb|fr|rf|[bruf])?('''|\"\"\"|'|")""", re.I | re.ASCII)
_STRING_END = {quote: re.compile(r"(?:\\[\s\S]|(?!%s)[^\\])*+%s" % (quote, quote))
               for quote in ("'", '"', "'''", '"""')}
_DIGITS = r"[0-9](?:_?[0-9])*"
_EXPONENT = rf"[eE][+-]?{_DIGITS}"
_OPERAND_NUMBER = re.compile(
    rf"0(?:[xX](?:_?[0-9a-fA-F])+|[oO](?:_?[0-7])+|[bB](?:_?[01])+)"
    rf"|(?:(?:{_DIGITS}\.(?:{_DIGITS})?|\.{_DIGITS})(?:{_EXPONENT})?|{_DIGITS}(?:{_EXPONENT})?)[jJ]?"
)
_OPERAND_OPERATOR = re.compile(r"\.\.\.|(?:\*\*|//|<<|>>|[-+*/%@&|^<>=!:])=|"
                               r"\*\*|//|<<|>>|->|[()[\]{}.,:;=+\-*/%@&|^~<>]")


def _operand_tokens(fragment):
    """Keep source spellings while lexing an AST-validated Python 3.11 operand."""
    i = 0
    while i < len(fragment):
        if trivia := _OPERAND_TRIVIA.match(fragment, i):
            i = trivia.end()
            continue
        if opening := _OPERAND_QUOTE.match(fragment, i):
            # The 3.11 f-string grammar does not reuse the outer quote delimiter.
            closing = _STRING_END[opening[1]].match(fragment, opening.end())
            kind, end = "STRING", closing.end()
        elif fragment[i].isidentifier():
            end = i + 1
            while end < len(fragment) and ("a" + fragment[end]).isidentifier():
                end += 1
            kind = "NAME"
        elif number := _OPERAND_NUMBER.match(fragment, i):
            kind, end = "NUMBER", number.end()
        else:
            kind, end = "OP", _OPERAND_OPERATOR.match(fragment, i).end()
        yield kind, fragment[i:end]
        i = end


def _portable_fstrings(src: str, tree: ast.Module) -> None:
    # New tokenizers accept PEP 701 even with ast.parse(feature_version=(3, 11)).
    # Check only f-string spans for grammar that the 3.11 tokenizer rejected.
    if not _FSTR_OPEN or not _FSTR_PREFIX.search(src):
        return
    lines = src.split("\n")
    pending = [tree]
    while pending:
        node = pending.pop()
        if not isinstance(node, ast.JoinedStr):
            pending.extend(ast.iter_child_nodes(node))
            continue
        for part in ast.walk(node):
            if isinstance(part, ast.FormattedValue) and part.format_spec is not None:
                for field in part.format_spec.values:
                    if (isinstance(field, ast.FormattedValue) and field.format_spec is not None
                            and any(isinstance(v, ast.FormattedValue) for v in field.format_spec.values)):
                        error = SyntaxError("Python 3.11 f-string format spec")
                        error.lineno = field.lineno
                        raise error
        start, end = node.lineno - 1, node.end_lineno - 1
        segment = [line.encode() for line in lines[start:end + 1]]
        segment[-1] = segment[-1][:node.end_col_offset]
        segment[0] = segment[0][node.col_offset:]
        fragment = b"\n".join(segment).decode()
        fragment_lines = fragment.split("\n")
        quotes = []
        previous_line = 1
        for tok in tokenize.generate_tokens(io.StringIO(fragment).readline):
            if tok.type in _FSTR_CLOSE:
                quotes.pop()
            elif quotes:
                escaped_line = tok.start[0] > previous_line and fragment_lines[previous_line - 1].endswith("\\")
                is_string = tok.type in _FSTR_OPEN or tok.type == tokenize.STRING
                if (tok.type == tokenize.COMMENT or escaped_line
                        or tok.type == tokenize.NL and len(quotes[-1]) == 1
                        or is_string and ("\\" in tok.string or any(quote in tok.string for quote in quotes))):
                    error = SyntaxError("Python 3.11 f-string syntax")
                    error.lineno = start + tok.start[0]
                    raise error
            if tok.type in _FSTR_OPEN:
                quotes.append(tok.string.lstrip("fFrR"))
            previous_line = tok.end[0]


def _decode_python(src: str | bytes) -> str:
    if isinstance(src, bytes):
        physical = src.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        encoding, _ = tokenize.detect_encoding(io.BytesIO(physical).readline)
        return src.decode(encoding)
    return src.removeprefix("\ufeff")


class _PythonLayers:
    def __init__(self, files, sink, index, load):
        self.files, self.sink = files, sink
        self.rules = source_rules(index, "python")
        self.paths = snapshot_paths(index, files)
        self.modules = defaultdict(set)
        self.initializers = {}
        self.load = load
        for path in sorted(self.paths):
            if not path.endswith(".py"):
                continue
            directory = posixpath.dirname(path)
            pkg = directory
            while pkg and posixpath.join(pkg, "__init__.py") in self.paths:
                pkg = posixpath.dirname(pkg)
            if pkg and directory != pkg:
                self._index_module(path, pkg)
            self._index_module(path, "")
            if directory == "src" or directory.startswith("src/"):
                self._index_module(path, "src")

    def _index_module(self, path, root):
        name = path.removeprefix(root + "/") if root else path
        name = name.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
        if name != "__init__" and all(part.isidentifier() for part in name.split(".")):
            self.modules[name].add(path)

    def replay(self, path, facts):
        self.initializers[path] = facts.py_init_state
        if not guarded(path, self.rules):
            return
        self.sink.note_source("python", path)
        for op in facts.layer_ops:
            self._request(path, op)
        for error in facts.errors:
            self.sink.record_error(LayerInputError("", "python", path, error.cause, error.line_or_none))

    def _request(self, path, op):
        line, offset, *args = op.args

        def record(operand, candidates, absolute):
            emit(self.sink, "python", path, line, offset, op.tag, operand, candidates,
                 "python-import-name" if absolute else "")

        if op.tag == "py-import":
            for name in args[0]:
                record(name, self.lookup(path, name, 0), True)
        elif op.tag == "py-from":
            name, level, children, aliases = args
            spelling = "." * level + name
            emitted_base = False
            for child in children:
                base, owners = self.from_import(path, name, level, child)
                if base and not emitted_base:
                    record(spelling, base, not level)
                    emitted_base = True
                if owners:
                    record(spelling + ("." if name else "") + child, owners, not level)
        else:
            loader, certain, literal, package, argument, children = args
            owners, absolute = [UNKNOWN], False
            if certain and literal is not None:
                absolute = not literal.startswith(".")
                if absolute:
                    owners = self.lookup(path, literal, 0)
                elif loader == _PY_LOADER and package:
                    tail = literal.lstrip(".")
                    up = len(literal) - len(tail) - 1
                    parts = package.split(".")
                    if up < len(parts) and all(part.isidentifier() for part in parts):
                        owners = self.lookup(path, ".".join(parts[:len(parts) - up] + ([tail] if tail else [])), 0)
            record(compact_json([loader, argument]), owners, absolute)
            if absolute and loader == _PY_BUILTIN:
                if children is None:
                    record(compact_json([loader, literal, "fromlist"]), [UNKNOWN], False)
                for child in children or ():
                    _, candidates = self.from_import(path, literal, 0, child)
                    if any(candidate.kind == "path" for candidate in candidates):
                        record(compact_json([loader, literal + "." + child]), candidates, True)

    def _package_binds(self, owner, child):
        if owner not in self.initializers:
            self.initializers[owner] = self.load(owner, self).py_init_state if owner in self.files else PY_INIT_UNKNOWN
        state = self.initializers[owner]
        return state.kind != "known" or child in state.names

    def _paths_at(self, base):
        return {p for p in (base + ".py", posixpath.join(base, "__init__.py")) if p in self.paths}

    def _relative(self, path, name, level):
        directory = posixpath.dirname(path)
        parts = directory.split("/") if directory else []
        packages = parts[1:] if parts and parts[0] == "src" else parts
        if level > len(packages) or not all(part.isidentifier() for part in packages[-level:]):
            return None
        base = parts[:len(parts) - level + 1]
        absolute = "/".join([*base, *name.split(".")]) if name else "/".join(base)
        return self._paths_at(absolute)

    def _absolute(self, path, name):
        directory = posixpath.dirname(path)
        owners = set(self.modules.get(name, ()))
        parts = name.split(".")
        if (directory and posixpath.join(directory, "__init__.py") not in self.paths
                and all(part.isidentifier() for part in parts)):
            owners.update(self._paths_at(posixpath.join(directory, *parts)))
        return owners

    def lookup(self, path, name, level):
        owners = self._relative(path, name, level) if level else self._absolute(path, name)
        if owners:
            return [path_candidate(owner, self.files) for owner in sorted(owners)]
        top = name.split(".", 1)[0]
        if level:
            return [UNKNOWN if owners is None else LOCAL_UNKNOWN_PATH]
        if self._absolute(path, top):
            return [UNKNOWN]
        if not _PY_TOP.fullmatch(top):
            return [UNKNOWN]
        return [external_candidate(top)]

    def from_import(self, source, name, level, child):
        base = self.lookup(source, name, level)
        if child == "*":
            return base, []
        lookup = name + "." + child if name else child
        owners = self._relative(source, lookup, level) if level else self._absolute(source, lookup)
        if owners:
            candidates = [path_candidate(owner, self.files) for owner in sorted(owners)]
            candidates.extend(candidate for candidate in base if candidate.kind == "path"
                              and (not candidate.target.endswith("/__init__.py") or self._package_binds(candidate.target, child)))
            return [c for c in base if c.kind == "path"], candidates
        # A concrete package may provide an attribute. A namespace alone cannot.
        return (base, []) if all(candidate.kind == "path" for candidate in base) else ([], base)


def _py_static_initializer(tree: ast.Module) -> frozenset[str] | None:
    names: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                                         and isinstance(stmt.value.value, str)):
            continue
        if isinstance(stmt, (ast.Import, ast.ImportFrom)) and all(alias.name != "*" for alias in stmt.names):
            if not isinstance(stmt, ast.ImportFrom) or stmt.module != "__future__":
                names.update(alias.asname or alias.name.split(".")[0] for alias in stmt.names)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and not stmt.decorator_list:
            names.add(stmt.name)
        elif isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Constant) and all(isinstance(t, ast.Name) for t in stmt.targets):
            names.update(t.id for t in stmt.targets)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and isinstance(stmt.value, ast.Constant):
            names.add(stmt.target.id)
        else:
            return None
    return None if "__getattr__" in names else frozenset(names)


@dataclass
class _PyScope:
    parent: _PyScope | None = None
    kind: str = ""
    bindings: dict[str, list[tuple[tuple[int, int], str | None, bool]]] = field(default_factory=lambda: defaultdict(list))
    handlers: dict[str, list[tuple[tuple[int, int], tuple[int, int]]]] = field(default_factory=lambda: defaultdict(list))
    redirects: dict[str, str] = field(default_factory=dict)
    redirected_roles: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))

    def binding_scope(self, name):
        direction = self.redirects.get(name)
        scope = self
        if direction == "global":
            while scope.parent:
                scope = scope.parent
        elif direction == "nonlocal":
            fallback = None
            scope = self.parent
            while scope is not None and scope.parent is not None:
                if scope.kind == "function":
                    fallback = fallback or scope
                    if name in scope.bindings:
                        return scope
                scope = scope.parent
            return fallback or self
        return scope

    def resolve(self, name, site):
        scope, first = self, True
        roles = set()
        while scope:
            target = scope.binding_scope(name)
            if target is not scope:
                scope = target
                first = False
            # A nested scope can write to this binding after any lexical assignment.
            roles.update(scope.redirected_roles.get(name, ()))
            events = scope.bindings.get(name, [])
            handler = max((start for start, end in scope.handlers.get(name, ()) if start <= site <= end),
                          default=None)
            for position, role, conditional in sorted(events, key=lambda event: event[0], reverse=True):
                # A closure may run before or after a later outer assignment.
                if first and position > site:
                    continue
                if handler is not None and position < handler:
                    break
                if role is not None:
                    roles.add(role)
                if not conditional and (first or position < site):
                    if role is not None:
                        return roles
                    break  # A deletion removes the earlier binding.
            if handler is not None:
                return roles | {""}
            if first and events and scope.kind == "function":
                return roles or {""}
            first = False
            scope = scope.parent
        roles.add({_PY_BUILTIN: _PY_BUILTIN, "__builtins__": "builtins"}.get(name, ""))
        return roles


def portable_facts(path, src, initializer, guarded_file):
    text = src.replace("\r\n", "\n").replace("\r", "\n")
    tree, errors, ops = None, (), []
    state = PY_INIT_UNKNOWN if initializer else PY_INIT_NA
    try:
        parsed = ast.parse(text, filename=path, feature_version=(3, 11))
        _portable_fstrings(text, parsed)
        tree = parsed
        if initializer and (names := _py_static_initializer(tree)) is not None:
            state = py_init_known(names)
        if guarded_file:
            _PyImports(ops, text).extract(tree)
    except RecursionError:
        errors = (ErrorFact("python-parse-cap", None),)
    except (SyntaxError, tokenize.TokenError) as exc:
        line = exc.args[1][0] if tree is not None and isinstance(exc, tokenize.TokenError) else getattr(exc, "lineno", None)
        errors = (ErrorFact("python-syntax", line),)
    return tree, state, tuple(ops), errors


def import_request(node, offset):
    names = tuple(alias.name for alias in node.names)
    aliases = tuple(alias.asname for alias in node.names)
    if isinstance(node, ast.Import):
        return BlobOpFact("py-import", (node.lineno, offset, names, aliases))
    return BlobOpFact("py-from", (node.lineno, offset, node.module or "", node.level, names, aliases))


_COND_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.Match) + (
    (ast.TryStar,) if hasattr(ast, "TryStar") else ()
)
_COMP_NODES = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


class _PyImports:
    """Iterative AST scope and dynamic-loader collector (safe on arbitrarily deep expressions)."""

    def __init__(self, ops, text):
        self.ops, self.text = ops, text
        self.scope = _PyScope()
        self.condition = 0
        self.calls = []
        self.nonlocal_events = []
        self.lines = text.split("\n")
        self.starts = [0]
        for line in self.lines:
            self.starts.append(self.starts[-1] + len(line) + 1)

    def offset(self, line, column):
        raw = self.lines[line - 1]
        return self.starts[line - 1] + (column if raw.isascii() else len(raw.encode()[:column].decode()))

    def bind(self, name, node, role=""):
        site = getattr(node, "end_lineno", node.lineno), getattr(node, "end_col_offset", node.col_offset)
        if self.scope.redirects.get(name) == "nonlocal":
            # An enclosing function can declare the binding after this definition.
            self.nonlocal_events.append((self.scope, name, role or ""))
        else:
            target = self.scope.binding_scope(name)
            if target is self.scope:
                target.bindings[name].append((site, role, bool(self.condition)))
            else:
                target.redirected_roles[name].add(role or "")

    def lexical_parent(self):
        parent = self.scope
        while parent and parent.kind == "class":
            parent = parent.parent
        return parent

    def _bind_targets(self, targets, bind_name, stack):
        pending = list(reversed(targets))
        extra = []
        while pending:
            target = pending.pop()
            if isinstance(target, ast.Name):
                bind_name(target.id)
            elif isinstance(target, (ast.Tuple, ast.List)):
                pending.extend(reversed(target.elts))
            elif isinstance(target, ast.Starred):
                pending.append(target.value)
            else:
                extra.append(target)
        if extra:
            stack.extend(reversed(extra))

    def _visit(self, root):
        stack: list[object] = [root]
        while stack:
            cur = stack.pop()
            if isinstance(cur, tuple):
                tag = cur[0]
                if tag == "cond":
                    self.condition += cur[1]
                elif tag == "restore":
                    self.scope = cur[1]
                    if cur[2] is not None:
                        self.condition = cur[2]
                elif tag == "enter_fn":
                    self.scope, self.condition = _PyScope(self.lexical_parent(), "function"), 0
                    args = cur[1]
                    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
                        if arg is not None:
                            self.bind(arg.arg, arg)
                elif tag == "enter_cls":
                    self.scope = _PyScope(self.lexical_parent(), "class")
                elif tag == "enter_comp":
                    self.scope = _PyScope(self.lexical_parent(), "function")
                elif tag == "target":
                    node = cur[1]
                    self._bind_targets(cur[2], lambda name, n=node: self.bind(name, n), stack)
                elif tag == "comp_target":
                    self._bind_targets([cur[1]], lambda name: self.scope.bindings[name].append(((0, 0), "", False)), stack)
                elif tag == "except_bind":
                    node = cur[1]
                    first = node.body[0]
                    self.scope.handlers[node.name].append(((first.lineno, first.col_offset),
                                                           (node.end_lineno, node.end_col_offset)))
                    self.bind(node.name, node, None)
                continue
            if isinstance(cur, ast.Import):
                for alias in cur.names:
                    top = alias.name.split(".")[0]
                    role = top if top in ("importlib", "builtins") and (not alias.asname or alias.name == top) else ""
                    self.bind(alias.asname or top, cur, role)
                self.ops.append(import_request(cur, self.offset(cur.lineno, cur.col_offset)))
            elif isinstance(cur, ast.ImportFrom):
                name, level = cur.module or "", cur.level
                for alias in cur.names:
                    role = ""
                    if not level and name == "importlib" and alias.name == "import_module":
                        role = _PY_LOADER
                    elif not level and name == "builtins" and alias.name == _PY_BUILTIN:
                        role = _PY_BUILTIN
                    self.bind(alias.asname or alias.name, cur, role)
                self.ops.append(import_request(cur, self.offset(cur.lineno, cur.col_offset)))
            elif isinstance(cur, ast.Name):
                if isinstance(cur.ctx, ast.Store):
                    self.bind(cur.id, cur)
                elif isinstance(cur.ctx, ast.Del):
                    self.bind(cur.id, cur, None)
            elif isinstance(cur, ast.Assign):
                stack.append(("target", cur, cur.targets))
                if cur.value is not None:
                    stack.append(cur.value)
            elif isinstance(cur, ast.AnnAssign):
                if cur.value is not None:
                    stack.extend((("target", cur, [cur.target]), cur.value))
                elif not isinstance(cur.target, ast.Name):
                    stack.append(cur.target)
                stack.append(cur.annotation)
            elif isinstance(cur, ast.NamedExpr):
                stack.extend((("target", cur, [cur.target]), cur.value))
            elif isinstance(cur, ast.Global):
                self.scope.redirects.update((name, "global") for name in cur.names)
            elif isinstance(cur, ast.Nonlocal):
                self.scope.redirects.update((name, "nonlocal") for name in cur.names)
            elif isinstance(cur, ast.Call):
                self.calls.append((cur, self.scope))
                stack.extend(reversed(list(ast.iter_child_nodes(cur))))
            elif isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.bind(cur.name, cur)
                steps: list[object] = [*cur.decorator_list]
                if cur.returns is not None:
                    steps.append(cur.returns)
                steps.extend((cur.args, ("enter_fn", cur.args), *cur.body, ("restore", self.scope, self.condition)))
                stack.extend(reversed(steps))
            elif isinstance(cur, ast.Lambda):
                stack.extend((("restore", self.scope, self.condition), cur.body, ("enter_fn", cur.args), cur.args))
            elif isinstance(cur, ast.ClassDef):
                self.bind(cur.name, cur)
                steps = [*cur.decorator_list, *cur.bases, *cur.keywords, ("enter_cls",), *cur.body, ("restore", self.scope, None)]
                stack.extend(reversed(steps))
            elif isinstance(cur, _COMP_NODES):
                gens = cur.generators
                steps = [gens[0].iter, ("enter_comp",)]
                for idx, gen in enumerate(gens):
                    if idx:
                        steps.append(gen.iter)
                    steps.append(("comp_target", gen.target))
                    steps.extend(gen.ifs)
                steps.extend([cur.key, cur.value] if isinstance(cur, ast.DictComp) else [cur.elt])
                steps.append(("restore", self.scope, None))
                stack.extend(reversed(steps))
            elif isinstance(cur, ast.ExceptHandler):
                steps = []
                if cur.type is not None:
                    steps.append(cur.type)
                if cur.name:
                    steps.append(("except_bind", cur))
                steps.extend(cur.body)
                stack.extend(reversed(steps))
            elif isinstance(cur, _COND_NODES):
                stack.append(("cond", -1))
                stack.extend(reversed(list(ast.iter_child_nodes(cur))))
                stack.append(("cond", 1))
            elif isinstance(cur, ast.BoolOp):
                steps = [cur.values[0], ("cond", 1), *cur.values[1:], ("cond", -1)]
                stack.extend(reversed(steps))
            elif isinstance(cur, ast.IfExp):
                stack.extend((("cond", -1), cur.orelse, cur.body, ("cond", 1), cur.test))
            else:
                stack.extend(reversed(list(ast.iter_child_nodes(cur))))

    def extract(self, tree):
        self._visit(tree)
        for scope, name, role in self.nonlocal_events:
            scope.binding_scope(name).redirected_roles[name].add(role)
        for node, scope in self.calls:
            callee = node.func
            if isinstance(callee, ast.Name):
                name = callee.id
                expected = {_PY_LOADER, _PY_BUILTIN}
                loader = None
            elif isinstance(callee, ast.Attribute) and isinstance(callee.value, ast.Name):
                name = callee.value.id
                if callee.attr == "import_module":
                    expected, loader = {"importlib"}, _PY_LOADER
                elif callee.attr == _PY_BUILTIN:
                    expected, loader = {"builtins"}, _PY_BUILTIN
                else:
                    continue
            else:
                continue
            roles = scope.resolve(name, (callee.lineno, callee.col_offset))
            valid = roles & expected
            if not valid:
                continue
            loader = loader or (_PY_LOADER if _PY_LOADER in valid else _PY_BUILTIN)
            literal, package, argument = self.operand(node, loader)
            certain = roles == valid and len(valid) == 1
            offset = self.offset(callee.lineno, callee.col_offset)
            children = self.fromlist(node) if loader == _PY_BUILTIN else ()
            self.ops.append(BlobOpFact("py-load", (callee.lineno, offset, loader, certain, literal,
                                                    package, argument, children)))

    def fromlist(self, node):
        value = node.args[3] if len(node.args) > 3 else next(
            (kw.value for kw in node.keywords if kw.arg == "fromlist"), None
        )
        if value is None or isinstance(value, ast.Constant) and not value.value:
            return ()
        if isinstance(value, (ast.Tuple, ast.List, ast.Set)) and all(
            isinstance(item, ast.Constant) and isinstance(item.value, str) for item in value.elts
        ):
            return tuple(dict.fromkeys(item.value for item in value.elts))
        return None

    def operand(self, node, loader):
        args = {kw.arg: kw.value for kw in node.keywords}
        name = node.args[0] if node.args else args.get("name")
        package = node.args[1] if len(node.args) > 1 else args.get("package")
        literal = name.value if isinstance(name, ast.Constant) and isinstance(name.value, str) else None
        pkg = package.value if isinstance(package, ast.Constant) and isinstance(package.value, str) else None
        if (literal is not None and not any(kw.arg is None for kw in node.keywords)
                and not any(isinstance(arg, ast.Starred) for arg in node.args)):
            if not literal.startswith(".") and (loader != _PY_BUILTIN or (
                len(node.args) < 5 and "level" not in args or isinstance(
                    level := node.args[4] if len(node.args) >= 5 else args.get("level"), ast.Constant
                ) and level.value == 0
            )):
                return literal, None, literal
            if loader == _PY_LOADER and pkg:
                return literal, pkg, compact_json([literal, pkg])
        callee_end = self.offset(node.func.end_lineno, node.func.end_col_offset)
        start = _CALL_TRIVIA.match(self.text, callee_end).end()
        end = self.offset(node.end_lineno, node.end_col_offset)
        fragment = self.text[start:end]
        if not fragment.startswith("("):
            error = SyntaxError("expected loader argument list")
            error.lineno = node.lineno
            raise error
        return None, None, compact_json(list(_operand_tokens(fragment[1:-1])))


_BARE_CR_RE = re.compile(r"\r(?!\n)")


def normalize_bare_cr_with_map(src: str) -> tuple[str, list[int] | None]:
    """Convert bare CR to LF while mapping physical line numbers back to original LF lines."""
    if not _BARE_CR_RE.search(src):
        return src, None
    phys_to_lf, parts, out = [0, 1], src.split("\n"), []
    last = len(parts) - 1
    for lf_line, part in enumerate(parts, start=1):
        crlf = lf_line <= last and part.endswith("\r")
        segs = (part[:-1] if crlf else part).split("\r")
        if len(segs) > 1:
            phys_to_lf.extend([lf_line] * (len(segs) - 1))
        out.append("\n".join(segs) + ("\r" if crlf else ""))
        if lf_line <= last:
            phys_to_lf.append(lf_line + 1)
    return "\n".join(out), phys_to_lf
