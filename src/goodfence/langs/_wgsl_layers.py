"""Resolve cached WGSL operations against one immutable snapshot."""

from collections import defaultdict, deque
from collections.abc import Iterator

from goodfence.config_values import package_name
from goodfence.langs._wgsl_ops import CONDITIONAL, PUBLIC, UNCERTAIN, WILDCARD
from goodfence.layer_match import EngineContext
from goodfence.model import Facts, LayerCandidate, LayerRef, LayerSite
from goodfence.source_io import LayerInputReadError


def _binding(op):
    _, _, _, canonical, alias, flags = op.args
    if op.tag == "wesl-use" or flags & WILDCARD:
        return None
    if op.tag == "wesl-import" and "::" not in canonical:
        return None  # A single unanchored WESL identifier does not import a module.
    return alias or canonical.rsplit("::", 1)[-1]


class _Index:
    """All declarations, including those in files outside the initial seed set."""

    def __init__(self, ctx, facts):
        self.ctx = ctx
        options = ctx.options.wgsl
        self.named = {p.name: p.root for p in options.package}
        roots = [options.package_root, *self.named.values()]
        self.roots = sorted(roots, key=lambda root: 0 if root == "." else len(root), reverse=True)
        self.external = set(options.external_packages)
        self.items = {}
        self.reexports = defaultdict(list)
        self.ambiguous = {}
        self.providers = {}
        self.suffixes = defaultdict(list)
        for path in sorted(ctx.paths.union(ctx.blocked)):
            stem, _, suffix = path.rpartition(".")
            if suffix.lower() in ("wesl", "wgsl") and suffix != suffix.lower():
                ctx.charge("probe")
                self.suffixes[stem, suffix.lower()].append(path)
        for path in sorted(facts):
            blob = facts[path]
            if blob.errors:
                error = blob.errors[0]
                detail = f"line {error.line_or_none}" if error.line_or_none else ""
                raise LayerInputReadError(path, error.cause, detail, fatal=error.cause.endswith("-cap"))
            for op in blob.declarations:
                ctx.charge("probe")
                _, _, name, flags = op.args
                certain = not flags & CONDITIONAL
                if op.tag == "wg-provider":
                    self.define(name, path, certain)
                elif op.tag == "wg-item":
                    self.export(path, name, certain)
            for op in blob.layer_ops:
                ctx.charge("probe")
                if op.tag == "wesl-import" and op.args[-1] & PUBLIC:
                    flags = op.args[-1]
                    name = "*" if flags & WILDCARD else _binding(op)
                    if name:
                        self.export(path, name, not flags & (CONDITIONAL | UNCERTAIN))
                        if name != "*":
                            self.reexports[path, name].append(op.args[3])

    def export(self, path, name, certain):
        self.items[path, name] = certain or self.items.get((path, name), False)

    def successors(self, key):
        origin = self.origin(key[0])
        for name in self.reexports[key]:
            self.ctx.charge("probe")
            root, parts = self.local(origin, name.split("::"))
            if root is None or not parts:
                continue
            for parent in self.modules(root, parts[:-1]):
                target = parent, parts[-1]
                if target in self.reexports:
                    yield target
                elif target not in self.items and (parent, "*") in self.items:
                    yield parent, "*"

    def unbounded(self, key):
        """Detect cyclic or open-ended re-exports without redirecting a site past its facade."""
        if key not in self.reexports:
            return False
        if key in self.ambiguous:
            return self.ambiguous[key]
        self.ctx.charge("state")
        active = {key}
        stack = [(key, self.successors(key))]
        while stack:
            current, edges = stack[-1]
            target = next(edges, None)
            if target is None:
                self.ambiguous[current] = False
                active.remove(current)
                stack.pop()
            elif target in active or target[1] == "*" or self.ambiguous.get(target):
                for ancestor in active:
                    self.ambiguous[ancestor] = True
                return True
            elif target not in self.ambiguous:
                self.ctx.charge("state")
                active.add(target)
                stack.append((target, self.successors(target)))
        return False

    def define(self, name, path, certain):
        node = self.providers
        for part in name.split("::"):
            self.ctx.charge("probe")
            node = node.setdefault(part, {})
        owner, definite = node.get(None, (path, False))
        if owner != path:
            raise LayerInputReadError(path, "conflicting-oil-provider", f"{name!r} also defined by {owner!r}")
        node[None] = (path, certain or definite)

    def provider(self, parts):
        node = self.providers
        result = None
        for part in parts:
            self.ctx.charge("probe")
            node = node.get(part)
            if node is None:
                break
            result = node.get(None, result)
        return result

    def origin(self, path):
        for root in self.roots:
            self.ctx.charge("probe")
            prefix = "" if root == "." else root + "/"
            if path.startswith(prefix):
                stem = path[len(prefix):].rsplit(".", 1)[0]
                return root, [] if stem == "package" else stem.split("/")
        return None, []

    def modules(self, root, parts):
        stem = "/".join(parts) if parts else "package"
        absolute = stem if root == "." else root + "/" + stem
        for suffix in ("wesl", "wgsl"):
            hits = self.ctx.lookup(root, stem + "." + suffix, floor=root)
            if hits:
                yield from hits
                return
            variants = self.suffixes.get((absolute, suffix))
            if variants:
                for path in variants:
                    self.ctx.charge("probe")
                    yield from self.ctx.lookup(".", path)
                return

    def local(self, origin, parts):
        """Return the selected package root and an absolute module path within it."""
        root, module = origin
        head, *tail = parts
        if head == "package":
            return root, tail
        if head == "self":
            return root, module + tail
        if head == "super":
            count = 1
            while count < len(parts) and parts[count] == "super":
                count += 1
            if count > len(module):
                return None, []
            return root, module[:-count] + parts[count:]
        return self.named.get(head), tail


class _Source:
    def __init__(self, index, path, blob):
        self.index = index
        self.path = path
        self.origin = index.origin(path)
        self.aliases = defaultdict(dict)
        for op in blob.layer_ops:
            name = _binding(op)
            if name:
                index.ctx.charge("probe")
                self.aliases[name][op.args[3], op.args[-1]] = None


class _Site:
    def __init__(self, source):
        self.source = source
        self.index = source.index
        self.ctx = self.index.ctx
        self.candidates = {}

    def add(self, kind, target=""):
        key = kind, target
        if key not in self.candidates:
            if len(self.candidates) >= 256:
                raise LayerInputReadError(self.source.path, "layer-candidate-cap", fatal=True)
            self.ctx.charge("contribution")
            self.candidates[key] = LayerCandidate(kind, target, kind, target)

    def wesl(self, root, parts, wildcard):
        found = False
        for path in self.index.modules(root, parts):
            self.add("path", path)
            found = True
        if not wildcard and parts:
            for path in self.index.modules(root, parts[:-1]):
                self.ctx.charge("probe")
                certain = self.index.items.get((path, parts[-1]))
                if certain is None and (path, "*") not in self.index.items:
                    continue
                self.add("path", path)
                if not certain or self.index.unbounded((path, parts[-1])):
                    self.add("unresolved")
                found = True
        return found

    def quoted(self, name):
        operand = name[1:].partition('"')[0]
        base = self.source.path.rpartition("/")[0]
        hits = self.ctx.lookup(base, operand, parents=True)
        for path in hits:
            self.add("path", path)
        if not hits:
            self.add("unresolved")

    def interpret(self, name, flags, *, oil):
        if flags & UNCERTAIN:
            self.add("unresolved")
        if name.startswith('"'):
            self.quoted(name)
            return
        parts = name.split("::")
        if flags & WILDCARD:
            parts.pop()
        provider = self.index.provider(parts) if oil else None
        if provider:
            path, certain = provider
            self.add("path", path)
            if not certain:
                self.add("unresolved")
        root, path = self.index.local(self.source.origin, parts)
        if root is not None and self.wesl(root, path, flags & WILDCARD):
            return
        if provider:
            return
        head = parts[0]
        if head not in self.index.named and package_name(head):
            self.add("external", head)
            if head in self.index.external:
                return
        self.add("unresolved")

    def resolve(self, op):
        line, offset, operand, name, _, flags = op.args
        shadowed = False
        if op.tag == "wesl-use":
            head, _, rest = name.partition("::")
            for binding, mask in self.source.aliases.get(head, ()):
                self.ctx.charge("probe")
                self.interpret(binding + "::" + rest, mask, oil=True)
                if not mask & (CONDITIONAL | UNCERTAIN):
                    shadowed = True
        if not shadowed:
            self.interpret(name, flags, oil=op.tag != "wesl-import")
        path = self.source.path
        site = LayerSite(path, line, offset, op.tag, "conditional" if flags & CONDITIONAL else "")
        candidates = tuple(self.candidates[k] for k in sorted(self.candidates))
        return LayerRef("wgsl", path, site, operand, candidates)


def resolve_wgsl(ctx: EngineContext, facts: Facts, seeds: frozenset[str]) -> Iterator[LayerRef]:
    """Index the workspace first, then visit each reachable source once, including excluded bridges."""
    index = _Index(ctx, facts)
    queue = deque()
    visited = set()

    def enqueue(path):
        if path not in visited:
            ctx.charge("state")
            visited.add(path)
            queue.append(path)

    for path in sorted(seeds):
        enqueue(path)
    while queue:
        path = queue.popleft()
        if path not in facts:
            raise LayerInputReadError(path, "missing-wgsl-facts")
        blob = facts[path]
        source = _Source(index, path, blob)
        for op in blob.layer_ops:
            if op.tag == "wesl-import" and "::" not in op.args[3]:
                continue
            ctx.charge("probe")
            ref = _Site(source).resolve(op)
            for candidate in ref.candidates:
                if candidate.kind == "path" and candidate.target.lower().endswith((".wesl", ".wgsl")):
                    enqueue(candidate.target)
            yield ref
