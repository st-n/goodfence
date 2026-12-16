"""Resolve portable C# dependency sites against snapshot declarations and Unity ownership."""

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterator
import re
from unicodedata import category

from goodfence.langs._manifests import UNKNOWN, external_candidate, path_candidate
from goodfence.layer_match import EngineContext
from goodfence.model import Facts, LayerRef, LayerSite, UnityIndex
from goodfence.source_io import LayerInputReadError

_CONDITIONAL = 0x01
_UNCERTAIN = 0x02
_GLOBAL_USING = 0x04
_ABSOLUTE = 0x08
_EDITOR = 0x80
_BUILTINS = frozenset(("System", "Microsoft", "UnityEngine", "UnityEditor", "NUnit"))
_MANAGED = frozenset(("UnityEditor", "NUnit"))
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))")


def _alias(operand):
    # Only the RHS is decoded by the extractor. The LHS ends before any comment or '='.
    raw = re.split(r"[\s/=]", operand.removeprefix("@"), maxsplit=1)[0]
    name = _ESCAPE.sub(lambda match: chr(int(match[1] or match[2], 16)), raw)
    return "".join(c for c in name if category(c) != "Cf")


class _Symbols:
    """Declarations remain workspace-wide even when global directives are assembly-local."""

    def __init__(self, ctx, facts):
        self.ctx = ctx
        self.namespaces = defaultdict(dict)
        self.types = defaultdict(dict)
        self.externals = _BUILTINS.union(ctx.options.csharp.external_namespaces)
        for path in sorted(facts):
            ctx.charge("state")
            blob = facts[path]
            if blob.errors:
                error = blob.errors[0]
                detail = f"line {error.line_or_none}" if error.line_or_none else ""
                raise LayerInputReadError(path, error.cause, detail, fatal=error.cause.endswith("-cap"))
            for op in blob.declarations:
                ctx.charge("probe")
                _, _, name, flags = op.args
                owners = (self.namespaces if op.tag == "cs-ns" else self.types)[name]
                owners[path] = not flags & _CONDITIONAL or owners.get(path, False)
        self.ordered = sorted(self.namespaces)

    def contributors(self, name):
        # "namespace A.B" also introduces A. Use a range instead of materializing every ancestor.
        if name in self.namespaces:
            yield self.namespaces[name]
        prefix = name + "."
        self.ctx.charge("probe")
        start = bisect_left(self.ordered, prefix)
        for i in range(start, len(self.ordered)):
            self.ctx.charge("probe")
            child = self.ordered[i]
            if not child.startswith(prefix):
                break
            yield self.namespaces[child]

    def lookup(self, form, name, floor):
        """Match at least one written component beyond a namespace or import prefix."""
        key = name
        while len(key) > floor:
            self.ctx.charge("probe")
            found = False
            if form != "cs-import" and key in self.types:
                found = True
                yield key, self.types[key]
            if form != "cs-static":
                for owners in self.contributors(key):
                    found = True
                    yield key, owners
            if found or form != "cs-qualified":
                return
            key = key.rpartition(".")[0]

    def external(self, name, floor):
        while len(name) > floor:
            self.ctx.charge("probe")
            if name in self.externals:
                return name
            name = name.rpartition(".")[0]
        return None


class _Usings:
    """Canonical targets resolved in the declaring scope, independent of consumer spelling."""

    def __init__(self, namespace):
        self.namespace = namespace
        self.aliases = defaultdict(dict)
        self.prefixes = {}

    def bind(self, ctx, op, names):
        bindings = self.prefixes
        if op.tag == "cs-alias":
            ctx.charge("probe")
            bindings = self.aliases[_alias(op.args[2])]
        definite = not op.args[-1] & _CONDITIONAL
        for name in names:
            ctx.charge("probe")
            bindings[name] = definite or bindings.get(name, False)


class _Site:
    def __init__(self, symbols, path, op):
        self.symbols = symbols
        self.ctx = symbols.ctx
        self.path = path
        self.form = op.tag
        self.line, self.offset, self.operand, qualified, context, self.flags = op.args
        self.name = qualified or self.operand
        self.namespace, self.scope, self.shadow = context.split("#")
        self.names = {}
        self.candidates = {}

    def add(self, candidate):
        key = candidate.kind, candidate.target
        if key not in self.candidates:
            if len(self.candidates) >= 256:
                raise LayerInputReadError(self.path, "layer-candidate-cap", fatal=True)
            self.ctx.charge("contribution")
            self.candidates[key] = candidate

    def match(self, name, floor=0):
        """Only an unconditional local binding rules out candidates at outer levels."""
        local = ""
        certain = False
        for local, owners in self.symbols.lookup(self.form, name, floor):
            for path, unconditional in owners.items():
                self.ctx.charge("probe")
                certain |= unconditional
                self.add(path_candidate(path, self.ctx.eligible))

        # Keep managed SDK rules effective even for a colliding declaration or a more specific policy root.
        external = self.symbols.external(name, floor)
        if external and (not certain or len(external) > len(local)):
            self.add(external_candidate("ns:" + external))
        root = name.partition(".")[0]
        if root in _MANAGED and len(root) > floor:
            self.add(external_candidate("ns:" + root))
        if self.form != "cs-qualified" and (local or external):
            self.ctx.charge("probe")
            self.names[name] = None
        return certain

    def visible(self, scopes, assembly):
        # A directive sees enclosing scopes. Peer directives in the same body are outside its scope.
        scope = self.scope
        groups = defaultdict(list)
        while True:
            self.ctx.charge("probe")
            if self.form == "cs-qualified" or scope != self.scope:
                bindings = scopes.get(scope)
                if bindings:
                    groups[bindings.namespace].append(bindings)
                if scope == "0" and assembly:
                    groups[""].append(assembly)
            if scope == "0":
                return groups
            scope = scope.rpartition(".")[0] or "0"

    def search(self, scopes, assembly):
        if self.flags & _UNCERTAIN:
            self.add(UNKNOWN)
            return
        if self.flags & _ABSOLUTE:
            self.match(self.name)
            return

        visible = self.visible(scopes, assembly)
        head, dot, tail = self.name.partition(".")
        namespace = self.namespace
        while True:
            self.ctx.charge("probe")
            groups = visible.get(namespace, ())
            for group in groups:
                definite = False
                for target, certain in group.aliases.get(head, {}).items():
                    self.ctx.charge("probe")
                    self.match(target + dot + tail)
                    definite |= certain
                if definite:
                    return

            direct = namespace + "." + self.name if namespace else self.name
            if self.match(direct, len(namespace)):
                return
            definite = False
            for group in groups:
                for prefix, certain in group.prefixes.items():
                    self.ctx.charge("probe")
                    definite |= self.match(prefix + "." + self.name, len(prefix)) and certain
            if definite or not namespace:
                return
            namespace = namespace.rpartition(".")[0]

    def reference(self, owner):
        if not self.candidates:
            if self.form == "cs-qualified" and not self.flags & _ABSOLUTE:
                return None
            self.add(UNKNOWN)
        site = LayerSite(self.path, self.line, self.offset, self.form, owner)
        candidates = tuple(self.candidates[key] for key in sorted(self.candidates))
        return LayerRef("csharp", self.path, site, self.operand, candidates, editor_guard=bool(self.flags & _EDITOR))


def resolve_csharp(
    ctx: EngineContext, facts: Facts, seeds: frozenset[str], index: UnityIndex | None,
) -> Iterator[LayerRef]:
    """Bind global directives before visiting seed files in deterministic physical order."""
    symbols = _Symbols(ctx, facts)

    def group(path):
        # Manual C# files outside Unity's inventory have no proven shared assembly.
        return index.owners.get(path, (path,)) if index is not None else None

    # Global using directives occur at compilation-unit scope and cannot depend on peer usings.
    # Store their decoded targets here. Expand candidates only when visiting a physical seed site.
    assemblies = {}
    for path in sorted(facts):
        for op in facts[path].layer_ops:
            ctx.charge("probe")
            flags = op.args[-1]
            if flags & _GLOBAL_USING and not flags & _UNCERTAIN:
                key = group(path)
                if key not in assemblies:
                    ctx.charge("state")
                    assemblies[key] = _Usings("")
                assemblies[key].bind(ctx, op, (op.args[3] or op.args[2],))

    for path in sorted(seeds):
        if path not in facts:
            raise LayerInputReadError(path, "missing-csharp-facts")
        owner = index.owners.get(path, "") if index is not None else ""
        assembly = assemblies.get(group(path))
        scopes = {}
        for op in facts[path].layer_ops:
            ctx.charge("probe")
            site = _Site(symbols, path, op)
            if site.form == "cs-qualified" and site.shadow != "0" and not site.flags & _ABSOLUTE:
                continue
            site.search(scopes, assembly)
            if site.form != "cs-qualified" and not site.flags & (_GLOBAL_USING | _UNCERTAIN):
                if site.scope not in scopes:
                    ctx.charge("state")
                    scopes[site.scope] = _Usings(site.namespace)
                scopes[site.scope].bind(ctx, op, site.names or (site.name,))
            ref = site.reference(owner)
            if ref:
                yield ref
