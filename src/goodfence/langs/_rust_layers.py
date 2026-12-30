"""Rust dependency extraction and snapshot-local module resolution."""

from __future__ import annotations

import posixpath
from collections import defaultdict

from goodfence.langs._cfamily_expr import delim_ends
from goodfence.langs._manifests import (
    LOCAL_UNKNOWN_PATH, UNKNOWN, compact_json, emit, external_candidate, frontend_index, guarded, local_path,
    path_candidate, snapshot_paths, source_rules,
)
from goodfence.langs._rust_syntax import (
    _add_path_attribute, _expand_use, _ident, _module_dirs, _path_attributes, _rust_string,
)


_LOCAL_TYPES = {"enum", "struct", "type", "union", "trait"}
_PRELUDE_CRATES = {"std", "core", "alloc", "proc_macro"}


def _inline_dirs(path_dir, base, name, overrides):
    """Keep an invalid directory as None so the region cannot inherit its parent's paths."""
    if base is None:
        return [None]
    dirs = {local_path(path_dir, item or ".") for item, _ in overrides}
    if all(conditional for _, conditional in overrides):
        dirs.add(local_path(base, name))
    if "." in dirs:
        dirs.remove(".")
        dirs.add("")
    return sorted(dirs, key=lambda d: (d is None, d))


def _module_files(path_dir, base, name, overrides, known):
    """The same file can have two child directories under cfg_attr(path)."""
    if base is None:
        return []
    candidates = {(local_path(path_dir, item), True) for item, _ in overrides}
    if all(conditional for _, conditional in overrides):
        candidates.add((posixpath.join(base, name + ".rs"), False))
        candidates.add((posixpath.join(base, name, "mod.rs"), False))
    return sorted(pair for pair in candidates if pair[0] in known)


def _capture_end(toks, opening):
    """Find the close of a precise-capturing `use<...>` bound."""
    depth = 1
    for i in range(opening + 1, len(toks)):
        raw = toks[i].raw
        if raw in ("{", "}", ";"):
            break
        if raw == "<":
            depth += 1
        elif raw in (">", ">>"):
            depth -= len(raw)
            if depth <= 0:
                return i + 1
    return opening + 1


def layer_code(toks, guarded):
    """Index module declarations once per live token stream, before binding targets."""
    ends = delim_ends(toks)
    scopes = {}
    pending = [None]
    while pending:
        region = pending.pop()
        lo, hi = region or (0, len(toks))
        local_types, children = set(), []
        scopes[region] = local_types, children
        i, overrides = lo, []
        while i < hi:
            raw = toks[i].raw
            if raw == "#" and i + 1 < hi and toks[i + 1].raw == "[" and ends[i + 1] >= 0:
                end = ends[i + 1]
                _add_path_attribute(overrides, toks, i + 2, end, ends)
                i = end + 1
                continue
            if raw == "mod" and i + 2 < hi and toks[i + 1].kind in ("IDENT", "RAW_IDENT"):
                name, tail = _ident(toks[i + 1]), toks[i + 2].raw
                if tail == "{" and ends[i + 2] >= 0:
                    child = (i + 3, ends[i + 2])
                    pending.append(child)
                    children.append((name, overrides, child))
                elif tail == ";":
                    children.append((name, overrides, None))
                overrides = []
            elif raw not in ("pub", "(") and toks[i].kind == "IDENT":
                if (raw in _LOCAL_TYPES and i + 1 < hi
                        and toks[i + 1].kind in ("IDENT", "RAW_IDENT")):
                    local_types.add(_ident(toks[i + 1]))
                overrides = []
            i = max(i, ends[i]) + 1
    return len(toks) if guarded else 0, scopes


def _layer_mods(root, known, code, contexts, package):
    """Walk one target, preserving every physical layout for each module name."""
    mods = defaultdict(set)
    pending = [((), root, None, frozenset(), None)]
    while pending:
        mid, path, base_override, ancestors, region = pending.pop()
        if region is None and path in ancestors:
            continue
        path_dir, base = _module_dirs(path, root, base_override, inline=region is not None)
        if base is not None:
            mods[mid].add(path)
        if path not in code:
            continue
        count, scopes = code[path]
        lo, hi = region or (0, count)
        local_types, children = scopes[region]
        contexts[path].append((mods, package, mid, lo, hi, path_dir, local_types, base))
        for name, overrides, child in children:
            if child is not None:
                for subdir in _inline_dirs(path_dir, base, name, overrides):
                    pending.append(((*mid, name), path, subdir, ancestors, child))
            else:
                for target, via_path in _module_files(path_dir, base, name, overrides, known):
                    child_base = posixpath.dirname(target) if via_path else None
                    pending.append(((*mid, name), target, child_base, ancestors | {path}, None))
    return mods


def _macro_regions(toks, ends):
    """Index macro matchers and stringify token trees, keeping expansion bodies visible."""
    skips, expansions = {}, set()
    i = 0
    while i + 2 < len(toks):
        if toks[i].raw == "macro_rules" and toks[i + 1].raw == "!" and i + 3 < len(toks):
            j = i + 4
            while j < ends[i + 3]:
                match_end = ends[j]
                if j < match_end and match_end + 2 < ends[i + 3] and toks[match_end + 1].raw == "=>":
                    body = match_end + 2
                    skips[j] = body
                    expansions.add(body)
                    j = max(body, ends[body]) + 1
                else:
                    j += 1
        elif _ident(toks[i]) == "stringify" and toks[i + 1].raw == "!" and ends[i + 2] >= 0:
            skips[i + 2] = ends[i + 2] + 1
            i = ends[i + 2]
        i = skips.get(i, i + 1)
    return skips, expansions


# Keep recursion outside the per-file frame. A self-referencing closure would
# retain both arrays until cyclic GC runs, which can be after the whole scan.
def _is_cfg(toks, ends, lo, hi):
    if lo >= hi:
        return False
    head = _ident(toks[lo])
    if head == "cfg":
        return True
    if head != "cfg_attr" or lo + 1 >= hi or toks[lo + 1].raw != "(":
        return False
    end, j = min(ends[lo + 1], hi), lo + 2
    while j < end and toks[j].raw != ",":
        j = max(j, ends[j]) + 1
    while j + 1 < end:
        j += 1
        start = j
        while j < end and toks[j].raw != ",":
            j = max(j, ends[j]) + 1
        if _is_cfg(toks, ends, start, j):
            return True
    return False


def _rust_layers_for_file(path, toks, ends, contexts, libs, bindings, known, files, sink):
    skips, expansions = _macro_regions(toks, ends)
    block_types = defaultdict(set)
    block_aliases = defaultdict(dict)
    uses = {}
    groups = []
    close_to_open = {end: idx for idx, end in enumerate(ends) if end >= 0 and toks[idx].raw in ("(", "[")}

    def has_cfg_attr(idx):
        k = idx - 1
        while k >= 0:
            if toks[k].raw == "pub":
                k -= 1
            elif toks[k].raw == ")" and k in close_to_open and close_to_open[k] > 0 and toks[close_to_open[k] - 1].raw == "pub":
                k = close_to_open[k] - 2
            elif toks[k].raw == "]" and k in close_to_open and close_to_open[k] > 0 and toks[close_to_open[k] - 1].raw == "#":
                open_b = close_to_open[k]
                if _is_cfg(toks, ends, open_b + 1, k):
                    return True
                k = open_b - 2
            else:
                break
        return False

    i = 0
    while i + 1 < len(toks):
        while groups and ends[groups[-1]] <= i:
            groups.pop()
        if i in skips:
            i = skips[i]
            continue
        tok, nxt = toks[i], toks[i + 1]
        scope = groups[-1] if groups else -1
        if tok.raw == "{" and ends[i] >= 0:
            groups.append(i)
        elif tok.raw == "use" and nxt.raw != "<":
            j = i + 1
            while j < len(toks) and toks[j].raw not in (";", "}", ")", "]"):
                j = max(j, ends[j]) + 1
            if j == len(toks) or toks[j].raw != ";":
                i = j
                continue
            aliases = []
            parts = _expand_use(toks, i + 1, j, [], layer=True, aliases=aliases)
            uses[i] = j, parts
            cond = has_cfg_attr(i)
            for segments, alias in zip(parts, aliases):
                name = alias or segments[-1]
                if name in _PRELUDE_CRATES:
                    block_aliases[scope][name] = (i, segments, cond)
            i = j
        elif tok.raw == "extern" and [t.raw for t in toks[i + 1:i + 4]] == ["crate", "self", "as"] and i + 4 < len(toks):
            block_aliases[scope][_ident(toks[i + 4])] = (i, ["crate"], has_cfg_attr(i))
        elif (tok.raw in _LOCAL_TYPES or tok.raw == "mod") and nxt.kind in ("IDENT", "RAW_IDENT"):
            block_types[scope].add(_ident(nxt))
        i += 1

    def record(token, form, operand, owners):
        if owners:
            emit(sink, "rust", path, token.line, token.start, form, operand, tuple(owners))

    def enclosing(i):
        deepest = {}
        for mods, pkg, mid, lo, hi, folder, local_types, base in contexts:
            if lo <= i < hi:
                regions = deepest.setdefault(id(mods), [])
                # Physical nesting is independent of how deeply the file is mounted.
                if regions and regions[0][5] < lo:
                    regions.clear()
                if not regions or regions[0][5] == lo:
                    regions.append((mods, pkg, mid, folder, local_types, lo, base))
        return [region for regions in deepest.values() for region in regions]

    def resolve(parts, i, qualified=False):
        owners = set()
        for mods, package, mid, _, local_types, lo, _ in enclosing(i) or [({}, None, (), "", (), 0, "")]:
            candidates = [parts]
            if parts[0] != "::":
                for scope in reversed(groups):
                    if scope + 1 < lo:
                        break
                    binding = block_aliases.get(scope, {}).get(parts[0])
                    if binding is not None and binding[0] != i:
                        aliased = [*binding[1], *parts[1:]]
                        candidates = [aliased, parts] if binding[2] else [aliased]
                        break
            for resolved in candidates:
                absolute = bool(resolved) and resolved[0] == "::"
                rest = resolved[absolute:]
                if not rest:
                    continue
                head = rest[0]
                lib, library = libs.get(package, ("", {}))
                cur_mods = mods
                if head == lib and library and (absolute or (*mid, head) not in cur_mods):
                    cur_mods, base, rest = library, (), rest[1:]
                elif head in ("crate", "self", "super") and not absolute:
                    base, rest = (() if head == "crate" else mid), rest[1:]
                    while head == "super" and base:
                        base = base[:-1]
                        head = rest[0] if rest else ""
                        if head == "super":
                            rest = rest[1:]
                elif not absolute and (*mid, head) in cur_mods:
                    base = mid
                elif not absolute and (head in local_types or any(
                    scope + 1 >= lo and head in block_types.get(scope, ()) for scope in reversed(groups)
                )):
                    continue
                elif head in bindings.get(package, ()):
                    continue  # The defining Cargo row carries the dependency.
                elif head in _PRELUDE_CRATES:
                    owners.add(external_candidate(head))
                    continue
                else:
                    if not qualified:
                        owners.add(UNKNOWN)
                    continue
                for segment in rest:
                    if (*base, segment) not in cur_mods:
                        break
                    base = (*base, segment)
                owners.update(path_candidate(target, files) for target in cur_mods.get(base, ()) if target != path)
                if base not in cur_mods:
                    owners.add(UNKNOWN)
        return owners

    def qualified_path(i, limit):
        if i + 1 >= limit:
            return i + 1
        tok, nxt = toks[i], toks[i + 1]
        absolute = tok.raw == "::"
        ident_kinds = ("IDENT", "RAW_IDENT")
        if not (absolute and nxt.kind in ident_kinds or tok.kind in ident_kinds and nxt.raw == "::"):
            return i + 1
        parts = ["::", _ident(nxt)] if absolute else [_ident(tok)]
        end = i + 1 + absolute
        while end + 1 < limit and toks[end].raw == "::" and toks[end + 1].kind in ident_kinds:
            parts.append(_ident(toks[end + 1]))
            end += 2
        if not (i and toks[i - 1].raw == "$" and parts[0] != "crate"):
            operand = "::" + "::".join(parts[1:]) if absolute else "::".join(parts)
            record(tok, "rust-use", operand, resolve(parts, i, qualified=True))
        return end

    i, n = 0, len(toks)
    explicit = set()
    conditional_paths = defaultdict(set)
    groups[:] = [-1]
    while i + 1 < n:
        while len(groups) > 1 and ends[groups[-1]] <= i:
            groups.pop()
        if i in skips:
            i = skips[i]
            continue
        if i in block_types or i in block_aliases or i in expansions:
            groups.append(i)
        tok, nxt = toks[i], toks[i + 1]
        bracket = i + 1 + (nxt.raw == "!")
        if tok.raw == "#" and bracket < n and toks[bracket].raw == "[" and ends[bracket] >= 0:
            end = ends[bracket]
            if nxt.raw == "[":
                j = end + 1
                while j < n and toks[j].raw in ("#", "[", "pub", "("):
                    j = max(j, ends[j]) + 1
                if j + 2 < n and toks[j].raw == "mod" and toks[j + 2].raw == ";" and j not in explicit:
                    for literal in _path_attributes(toks, bracket + 1, end, ends):
                        folders = {ctx[3] for ctx in enclosing(j)} or {posixpath.dirname(path)}
                        targets = {local_path(folder, literal) if folder is not None else None for folder in folders}
                        owners = {path_candidate(t, files) for t in targets & known}
                        if None in targets:
                            owners.add(UNKNOWN)
                        record(toks[j], "rust-path", literal, owners or {LOCAL_UNKNOWN_PATH})
                        if _ident(toks[bracket + 1]) == "cfg_attr":
                            conditional_paths[j].update(targets & known)
                        else:
                            explicit.add(j)
            i = bracket + 1
            while i < end:
                i = qualified_path(i, end)
            i = end + 1
            continue
        include = i
        root = i + (tok.raw == "::")
        if root + 2 < n and _ident(toks[root]) in ("std", "core") and toks[root + 1].raw == "::":
            include = root + 2
            if (include + 4 < n and _ident(toks[include]) == "prelude" and toks[include + 1].raw == "::"
                    and toks[include + 2].kind in ("IDENT", "RAW_IDENT") and toks[include + 3].raw == "::"):
                include += 4
        if tok.raw == "use":
            if nxt.raw == "<":
                i = _capture_end(toks, i + 1)
                continue
            j, paths = uses.get(i, (i + 1, ()))
            for parts in paths:
                if parts != ["::"]:
                    operand = "::" + "::".join(parts[1:]) if parts[0] == "::" else "::".join(parts)
                    record(tok, "rust-use", operand, resolve(parts, i))
            i = j + (j < n and toks[j].raw == ";")
            continue
        if tok.raw == "extern" and nxt.raw == "crate" and i + 2 < n:
            name = _ident(toks[i + 2])
            record(tok, "rust-use", name, resolve([name] if name == "self" else ["::", name], i))
        elif tok.raw == "mod" and i not in explicit and i + 2 < n and toks[i + 2].raw == ";":
            name = _ident(nxt)
            # Resolve this declaration in its own file, even when another cfg branch
            # mounts a different file at the same logical name or this edge closes a cycle.
            targets = conditional_paths.pop(i, set())
            for _, _, _, folder, _, _, base in enclosing(i):
                targets.update(t for t, _ in _module_files(folder, base, name, (), known))
            in_expansion = any(scope in expansions for scope in groups)
            record(tok, "rust-mod", nxt.raw, {path_candidate(t, files) for t in targets}
                   or (set() if in_expansion else {LOCAL_UNKNOWN_PATH}))
        elif (include + 2 < n and _ident(toks[include]) == "include" and toks[include + 1].raw == "!"
              and ends[include + 2] > include + 2):
            if include != i:
                qualified_path(i, include + 1)
            args = toks[include + 3:ends[include + 2]]
            i = ends[include + 2]
            if args and args[0].raw == "$":
                i += 1
                continue
            if args and args[-1].raw == ",":
                args = args[:-1]
            literal = _rust_string(args[0]) if len(args) == 1 else None
            target = local_path(posixpath.dirname(path), literal) if literal is not None else None
            owners = ({path_candidate(target, files)} if target in known else
                      {LOCAL_UNKNOWN_PATH} if target is not None else {UNKNOWN})
            record(toks[include], "rust-include",
                   literal if literal is not None else compact_json([(t.kind, t.raw) for t in args]), owners)
        else:
            i = qualified_path(i, n)
            continue
        i += 1


def _scan_rust_layers(files, sink, index, raw_tokens, *, replay=None):
    index = frontend_index(files, sink, "rust", index)
    rules = source_rules(index, "rust")
    known = snapshot_paths(index, files)
    contexts, libs, bindings = defaultdict(list), {}, {}
    packages = index.rust_packages
    for path, package in packages.items():
        rows = package["dependencies"]
        bindings[path] = {row.alias.replace("-", "_") for row in rows}
        for row in rows:
            if row.unrenamed_path in packages:
                name = packages[row.unrenamed_path]["lib_name"]
                bindings[path].add(name.replace("-", "_"))
        if not guarded(path, rules):
            continue
        sink.note_source("rust", path)
        for row in (row for row in rows if row.endpoints):
            candidates = [path_candidate(target, files) if kind == "path" else external_candidate(target)
                          if kind == "external" else UNKNOWN for kind, target in row.endpoints]
            dep_kind = row.table[-1].replace("_", "-")
            emit(sink, "rust", path, row.line, row.offset, "cargo-dep", row.alias, candidates,
                 compact_json([*row.table, row.alias]), is_dev=dep_kind == "dev-dependencies",
                 is_build=dep_kind == "build-dependencies", target_scope=row.table[1] if len(row.table) > 1 else "")
    if raw_tokens is None:
        return
    code = raw_tokens
    for package, meta in index.rust_packages.items():
        for tag, root in meta["roots"]:
            mods = _layer_mods(root, known, code, contexts, package)
            if tag == "lib":
                libs[package] = (meta["lib_name"].replace("-", "_"), mods)
    for path in sorted(p for p in code if guarded(p, rules)):
        count, scopes = code[path]
        tokens, ends = replay(path)
        if len(tokens) != count or len(ends) != count:
            raise ValueError(f"Rust layer token count changed for {path}")
        if any(region is not None and not 0 <= region[0] <= region[1] <= count for region in scopes):
            raise ValueError(f"Invalid Rust layer region for {path}")
        sink.note_source("rust", path)
        _rust_layers_for_file(path, tokens, ends, contexts[path], libs, bindings, known, files, sink)
        del tokens, ends
