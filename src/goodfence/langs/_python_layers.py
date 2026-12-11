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
from goodfence.model import LayerInputError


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
    def __init__(self, files, sink, index):
        self.files, self.sink = files, sink
        self.rules = source_rules(index, "python")
        self.paths = snapshot_paths(index, files)
        self.modules = defaultdict(set)
        self.initializers = {}
        self.trees = {}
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

    def decode_error(self, path):
        if guarded(path, self.rules):
            self.sink.note_source("python", path)
            self.sink.record_error(LayerInputError("", "python", path, "python-decode"))

    def _parse(self, path, src):
        tree = ast.parse(src, filename=path, feature_version=(3, 11))
        _portable_fstrings(src, tree)
        return tree

    def scan(self, path, src):
        initializer = path.endswith("/__init__.py") or path == "__init__.py"
        guarded_file = guarded(path, self.rules)
        if not guarded_file and not initializer:
            return None
        if guarded_file:
            self.sink.note_source("python", path)
        text = src.replace("\r\n", "\n").replace("\r", "\n")
        try:
            tree = self.trees.pop(path, None) or self._parse(path, text)
        except (SyntaxError, tokenize.TokenError) as exc:
            if initializer:
                self.initializers[path] = None
            if guarded_file:
                self.sink.record_error(LayerInputError("", "python", path, "python-syntax", getattr(exc, "lineno", None)))
            return None
        except RecursionError:
            if initializer:
                self.initializers[path] = None
            if guarded_file:
                self.sink.record_error(LayerInputError("", "python", path, "python-parse-cap"))
            return None
        if initializer:
            self.initializers[path] = _py_static_initializer(tree)
        if guarded_file:
            try:
                _PyImports(self, path, text).extract(tree)
            except RecursionError:
                self.sink.record_error(LayerInputError("", "python", path, "python-parse-cap"))
            except tokenize.TokenError as exc:
                self.sink.record_error(LayerInputError("", "python", path, "python-syntax", exc.args[1][0]))
            except SyntaxError as exc:
                self.sink.record_error(LayerInputError("", "python", path, "python-syntax", exc.lineno))
        return tree

    def _package_binds(self, owner, child):
        if owner not in self.initializers:
            try:
                tree = self._parse(owner, _decode_python(self.files[owner]))
            except (KeyError, SyntaxError, tokenize.TokenError, UnicodeError, LookupError, RecursionError):
                self.initializers[owner] = None
            else:
                self.initializers[owner] = _py_static_initializer(tree)
                self.trees[owner] = tree
        names = self.initializers[owner]
        return names is None or child in names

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


class _PyImports(ast.NodeVisitor):
    def __init__(self, resolver, path, text):
        self.resolver, self.path, self.text = resolver, path, text
        self.scope = _PyScope()
        self.condition = 0
        self.calls = []
        self.nonlocal_events = []
        self.lines = text.split("\n")
        self.starts = [0]
        for line in self.lines:
            self.starts.append(self.starts[-1] + len(line) + 1)

    def record(self, node, form, operand, candidates, absolute):
        offset = self.offset(node.lineno, node.col_offset)
        emit(self.resolver.sink, "python", self.path, node.lineno, offset, form, operand, candidates,
             "python-import-name" if absolute else "")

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

    def visit_Import(self, node):
        for alias in node.names:
            top = alias.name.split(".")[0]
            role = top if top in ("importlib", "builtins") and (not alias.asname or alias.name == top) else ""
            self.bind(alias.asname or top, node, role)
            self.record(node, "py-import", alias.name, self.resolver.lookup(self.path, alias.name, 0), True)

    def visit_ImportFrom(self, node):
        name, level = node.module or "", node.level
        spelling = "." * level + name
        emitted_base = False
        for alias in node.names:
            role = ""
            if not level and name == "importlib" and alias.name == "import_module":
                role = _PY_LOADER
            elif not level and name == "builtins" and alias.name == _PY_BUILTIN:
                role = _PY_BUILTIN
            self.bind(alias.asname or alias.name, node, role)
            base, owners = self.resolver.from_import(self.path, name, level, alias.name)
            if base and not emitted_base:
                self.record(node, "py-from", spelling, base, not level)
                emitted_base = True
            child = spelling + ("." if name else "") + alias.name
            if owners:
                self.record(node, "py-from", child, owners, not level)

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Store):
            self.bind(node.id, node)
        elif isinstance(node.ctx, ast.Del):
            self.bind(node.id, node, None)

    def assignment(self, node, targets):
        if node.value is not None:
            self.visit(node.value)
        for target in targets:
            self.target(target, lambda name: self.bind(name, node))

    def target(self, target, bind):
        if isinstance(target, ast.Name):
            bind(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.target(item, bind)
        elif isinstance(target, ast.Starred):
            self.target(target.value, bind)
        else:
            self.visit(target)

    def visit_Assign(self, node):
        self.assignment(node, node.targets)

    def visit_AnnAssign(self, node):
        self.visit(node.annotation)
        if node.value is not None:
            self.assignment(node, [node.target])
        elif not isinstance(node.target, ast.Name):
            self.visit(node.target)

    def visit_NamedExpr(self, node):
        self.assignment(node, [node.target])

    def visit_Global(self, node):
        self.scope.redirects.update((name, "global") for name in node.names)

    def visit_Nonlocal(self, node):
        self.scope.redirects.update((name, "nonlocal") for name in node.names)

    def visit_Call(self, node):
        self.calls.append((node, self.scope))
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self.bind(node.name, node)
        for expr in (*node.decorator_list, node.returns):
            if expr is not None:
                self.visit(expr)
        self.visit(node.args)
        self.function_body(node.args, node.body)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        self.visit(node.args)
        self.function_body(node.args, [node.body])

    def function_body(self, args, body):
        outer, condition = self.scope, self.condition
        self.scope, self.condition = _PyScope(self.lexical_parent(), "function"), 0
        for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
            if arg is not None:
                self.bind(arg.arg, arg)
        for stmt in body:
            self.visit(stmt)
        self.scope, self.condition = outer, condition

    def visit_ClassDef(self, node):
        self.bind(node.name, node)
        for expr in (*node.decorator_list, *node.bases, *node.keywords):
            self.visit(expr)
        outer = self.scope
        self.scope = _PyScope(self.lexical_parent(), "class")
        for stmt in node.body:
            self.visit(stmt)
        self.scope = outer

    def comprehension(self, node):
        generators = node.generators
        self.visit(generators[0].iter)
        outer = self.scope
        self.scope = _PyScope(self.lexical_parent(), "function")

        def bind(name):
            self.scope.bindings[name].append(((0, 0), "", False))

        for index, gen in enumerate(generators):
            if index:
                self.visit(gen.iter)
            self.target(gen.target, bind)
            for clause in gen.ifs:
                self.visit(clause)
        for expr in [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]:
            self.visit(expr)
        self.scope = outer

    visit_ListComp = visit_SetComp = visit_DictComp = visit_GeneratorExp = comprehension

    def lexical_parent(self):
        parent = self.scope
        while parent and parent.kind == "class":
            parent = parent.parent
        return parent

    def visit_ExceptHandler(self, node):
        if node.type is not None:
            self.visit(node.type)
        if node.name:
            first = node.body[0]
            self.scope.handlers[node.name].append(((first.lineno, first.col_offset),
                                                   (node.end_lineno, node.end_col_offset)))
            self.bind(node.name, node, None)
        for stmt in node.body:
            self.visit(stmt)

    def conditional(self, node):
        self.condition += 1
        self.generic_visit(node)
        self.condition -= 1

    visit_If = visit_For = visit_AsyncFor = visit_While = visit_Try = visit_TryStar = visit_Match = conditional

    def visit_BoolOp(self, node):
        self.visit(node.values[0])
        self.condition += 1
        for expr in node.values[1:]:
            self.visit(expr)
        self.condition -= 1

    def visit_IfExp(self, node):
        self.visit(node.test)
        self.condition += 1
        self.visit(node.body)
        self.visit(node.orelse)
        self.condition -= 1

    def extract(self, tree):
        self.visit(tree)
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
            owners, absolute = [UNKNOWN], False
            if roles == valid and len(valid) == 1 and literal is not None:
                absolute = not literal.startswith(".")
                if absolute:
                    owners = self.resolver.lookup(self.path, literal, 0)
                elif loader == _PY_LOADER and package:
                    tail = literal.lstrip(".")
                    up = len(literal) - len(tail) - 1
                    parts = package.split(".")
                    if up < len(parts) and all(part.isidentifier() for part in parts):
                        owners = self.resolver.lookup(self.path, ".".join(parts[:len(parts) - up] + ([tail] if tail else [])), 0)
            self.record(callee, "py-load", compact_json([loader, argument]), owners, absolute)
            if absolute and loader == _PY_BUILTIN:
                self.fromlist(node, callee, literal)

    def fromlist(self, node, callee, name):
        value = node.args[3] if len(node.args) > 3 else next(
            (kw.value for kw in node.keywords if kw.arg == "fromlist"), None
        )
        if value is None or isinstance(value, ast.Constant) and not value.value:
            return
        if isinstance(value, (ast.Tuple, ast.List, ast.Set)) and all(
            isinstance(item, ast.Constant) and isinstance(item.value, str) for item in value.elts
        ):
            for child in dict.fromkeys(item.value for item in value.elts):
                _, candidates = self.resolver.from_import(self.path, name, 0, child)
                if any(candidate.kind == "path" for candidate in candidates):
                    self.record(callee, "py-load", compact_json([_PY_BUILTIN, name + "." + child]), candidates, True)
        else:
            self.record(callee, "py-load", compact_json([_PY_BUILTIN, name, "fromlist"]), [UNKNOWN], False)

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
