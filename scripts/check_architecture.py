"""Check the frozen source inventory, import graph and physical line budgets."""

from __future__ import annotations

import argparse
import ast
from fnmatch import fnmatchcase
from graphlib import CycleError, TopologicalSorter
from hashlib import sha256
from importlib.util import resolve_name
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SRC = "src/goodfence/"
# Pin the semantic tables independently of comments, whitespace and S10 activation.
RANK_HASH = "5fb216f631610b9bf9d9daf76589ef0c7eb01b113c01327414024542563d2f0e"
LOC_HASH = "d2b1b32313fd9c74aca70856e8a95e93dcefaf63309a4e10af28854aef6805bf"
CACHE_API = {
    "__future__": {"annotations"},
    "hashlib": {"sha256"},
    "json": {"JSONEncoder", "loads"},
    "operator": {"itemgetter"},
    "re": {"finditer"},
    "struct": {"Struct", "pack", "unpack_from", "error"},
    "sys": {"getsizeof"},
    "goodfence.cache_fields": {"validate_fields"},
    "goodfence.model": {
        "BlobFacts", "BlobOpFact", "CppLayerOp", "ErrorFact", "FunctionFact", "JsSiteFact",
        "PyInitState", "RustTokenFact", "StatementFact", "SuppressionFact",
    },
}
LOADERS = {
    "__import__", "import_module", "exec", "eval", "exec_module", "load_module", "run_module", "run_path",
    "spec_from_file_location", "module_from_spec", "SourceFileLoader", "SourcelessFileLoader",
}


_RANK_KEYS = frozenset(f"{i:02}" for i in range(16))


def _parse_rank_table(raw, section):
    if not isinstance(raw, dict):
        raise ValueError(f"[{section}] must be a table of rank -> module list")
    parsed = {}
    for rank_key, group in raw.items():
        if rank_key not in _RANK_KEYS:
            raise ValueError(f"invalid rank {rank_key!r} in [{section}]")
        if not isinstance(group, list) or not all(isinstance(p, str) for p in group):
            raise ValueError(f"[{section}].{rank_key} must be a list of module paths")
        rank = int(rank_key)
        for mod in group:
            if mod in parsed:
                raise ValueError(f"duplicate module {mod!r} in [{section}]")
            parsed[mod] = rank
    return parsed


def manifest(root):
    arch = tomllib.loads((root / "scripts/architecture.toml").read_text("utf-8"))
    limits = tomllib.loads((root / "scripts/loc_limits.toml").read_text("utf-8"))
    pending = arch.pop("pending", {})
    if pending != {}:
        raise ValueError("[pending] must be an empty table")
    if sha256(json.dumps(arch, sort_keys=True).encode()).hexdigest() != RANK_HASH:
        raise ValueError("stale rank or defense table (including initializer ranks)")
    if sha256(json.dumps(limits, sort_keys=True).encode()).hexdigest() != LOC_HASH:
        raise ValueError("stale LOC ceiling table")
    ranks = _parse_rank_table(arch["ranks"], "ranks")
    retired = _parse_rank_table(arch.get("retired", {}), "retired")
    if overlap := ranks.keys() & retired.keys():
        raise ValueError(f"retired modules still in [ranks]: {sorted(overlap)}")
    limits["retired"] = retired
    limits["test_suites"] = {p: limits["test_suite_max"][k] for k, p in arch["test_suites"].items()}
    return ranks, arch["defense"], pending, limits


def generate(ranks, defense):
    """Use the canonical format_layer_rules ordering without importing the product."""
    rules = {}
    for rank in range(16):
        sources = sorted(SRC + p for p, r in ranks.items() if r == rank)
        targets = sorted(SRC + p for p, r in ranks.items() if r >= rank)
        rules[f"gf-rank-{rank:02}"] = sources, targets, "Internal imports must descend in rank."
    for name, (source, target) in defense.items():
        rules[name] = [source], [target], f"Keep {source} independent of {target}."
    rows = []
    for name, (sources, targets, reason) in sorted(rules.items()):
        rows.append(f'[[layers.forbid]]\nid = "{name}"\nlangs = ["python"]\n'
                    f'from = {json.dumps(sources)}\nto = {json.dumps(targets)}\nreason = "{reason}"\n')
    return "\n".join(rows)


def sources(root, ranks, pending, limits):
    runtime = root / SRC
    present = {p.relative_to(runtime).as_posix() for p in runtime.rglob("*.py")}
    expected = ranks.keys() | limits.get("retired", {}).keys()
    missing = expected - present
    extra = present - expected
    if missing or extra:
        raise ValueError(f"missing runtime {sorted(missing)}, unlisted runtime {sorted(extra)}")
    paths = {SRC + p for p in present}
    if (root / ".git").exists():
        raw = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard",
                                       "-z", "--", "*.py"], cwd=root)
        paths.update(os.fsdecode(p) for p in raw.split(b"\0") if p)
    else:
        paths.update(p.relative_to(root).as_posix() for p in root.rglob("*.py"))
    special = {
        SRC + "agent/safeio.py": limits["safeio_max"],
        "scripts/verify_export.py": limits["verify_export_max"],
        "scripts/check_architecture.py": limits["checker_max"],
    }
    files = {}
    sizes = {}
    for path in sorted(paths):
        file = root / path
        if file.is_symlink() or not file.is_file():
            raise ValueError(f"missing or nonregular Python file {path}")
        data = file.read_bytes()
        size = data.count(b"\n") + int(bool(data) and not data.endswith(b"\n"))
        limit = min(limits["repo_py_max"], special.get(path, limits["repo_py_max"]))
        if path.startswith(SRC):
            rel = path.removeprefix(SRC)
            limit = min(limit, limits["runtime_max"], limits["runtime"][rel])
            files[rel] = data
        if path.startswith("tests/") and path not in limits["existing_tests"]:
            suite = Path(path).parent.as_posix()
            limit = min(limit, limits["new_test_max"], limits["test_suites"].get(suite, limit))
        if size > limit:
            raise ValueError(f"LOC {path}: {size} > {limit}")
        sizes[path] = size
    runtime_max = max(sizes[SRC + p] for p in files)
    return files, runtime_max, max(sizes.values())


def check_cache(tree, imports, path="cache_ir.py"):
    """Only allow module aliases as direct receivers of the listed members."""
    modules = {}
    for name, member, alias in imports:
        if path == "cache_fields.py" or name not in CACHE_API or member and member not in CACHE_API[name]:
            raise ValueError(f"{path} forbidden import {name} {member}")
        if not member:
            modules[alias or name] = name
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for node, parent in parents.items():
        if isinstance(node, ast.Name) and node.id in modules:
            if not (isinstance(parent, ast.Attribute) and parent.attr in CACHE_API[modules[node.id]]):
                raise ValueError(f"{path} forbidden module access {node.id} at {node.lineno}")
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = node.id if isinstance(node, ast.Name) else node.attr
            if name.startswith("__") or name in {
                "open", "read", "write", "input", "print", "breakpoint", "globals", "locals", "vars",
                "read_bytes", "write_bytes", "read_text", "write_text", "socket", "system", "popen",
            }:
                raise ValueError(f"{path} forbidden access {name} at {node.lineno}")
            if name == "getattr" and not (path == "cache_ir.py" and isinstance(parent, ast.Call) and parent.func is node
                                         and ast.unparse(parent) == "getattr(op, field)"):
                raise ValueError(f"{path} forbidden indirect attribute access")


def imports(tree, package):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                yield item.name, "", item.asname
        elif isinstance(node, ast.ImportFrom):
            name = resolve_name("." * node.level + (node.module or ""), package)
            for item in node.names:
                if item.name == "*" or item.name in LOADERS:
                    raise ValueError(f"star or dynamic import at {node.lineno}")
                yield name, item.name, item.asname
        elif (isinstance(node, ast.Name) and node.id in LOADERS
              or isinstance(node, ast.Attribute) and node.attr in LOADERS
              or isinstance(node, ast.Subscript) and loader_name(node.slice)
              or isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr"
              and len(node.args) >= 2 and loader_name(node.args[1])):
            raise ValueError(f"dynamic import at {node.lineno}")


def loader_name(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in LOADERS


def parents(path):
    for parent in Path(path).parents:
        yield (parent / "__init__.py").as_posix()


def graph(files, ranks, defense, retired=None):
    all_ranks = {**ranks, **(retired or {})}
    modules = {}
    initializers = {}
    for path in files:
        name = "goodfence." + path[:-3].replace("/", ".")
        modules[name] = path
        if name.endswith(".__init__"):
            modules[name.removesuffix(".__init__")] = path
            initializers[path] = {
                node.id for node in ast.walk(ast.parse(files[path], filename=path))
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
            }
    explicit = set()
    implicit = set()
    errors = []
    for path, data in sorted(files.items()):
        package = "goodfence" + "".join("." + p for p in Path(path).parent.parts)
        tree = ast.parse(data, filename=path)
        try:
            bindings = list(imports(tree, package))
        except (ValueError, ImportError) as exc:
            raise ValueError(f"{path}: {exc}") from exc
        if path in ("cache_ir.py", "cache_fields.py"):
            check_cache(tree, bindings, path)
        for parent in parents(path):
            if parent != path:
                implicit.add((path, parent))
        for name, member, _ in bindings:
            if Path(path).name == "__init__.py" and name != "__future__":
                errors.append(f"initializer import in {path}: {name}")
            if name.split(".")[0] != "goodfence":
                continue
            if name not in modules:
                raise ValueError(f"{path}: unresolved import {name}")
            target = modules.get(f"{name}.{member}", modules[name])
            if member and target == modules[name] and target in initializers and member not in initializers[target]:
                raise ValueError(f"{path}: unresolved package import {name}.{member}")
            explicit.add((path, target))
            implicit.update((path, p) for p in parents(target) if p != target)
    deps = {p: set() for p in files}
    for src, dst in sorted(explicit | implicit):
        deps[src].add(dst)
        if (src, dst) in explicit:
            if all_ranks[dst] >= all_ranks[src]:
                errors.append(f"rank inversion {src} -> {dst}")
            for rule, (a, b) in defense.items():
                if fnmatchcase(SRC + src, a) and fnmatchcase(SRC + dst, b):
                    errors.append(f"{rule}: {src} -> {dst}")
        if (src, dst) in implicit:
            if all_ranks[dst] != 0 or (src in initializers and dst not in set(parents(src))):
                errors.append(f"implicit initializer rank {src} -> {dst}")
    try:
        tuple(TopologicalSorter(deps).static_order())
    except CycleError as exc:
        errors.append(f"cycle {exc.args[1]}")
    if errors:
        raise ValueError("\n".join(errors))
    return {"explicit": sorted(explicit), "implicit": sorted(implicit)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="validate the source tree (default)")
    mode.add_argument("--generate", action="store_true", help="print the release policy section")
    mode.add_argument("--graph", action="store_true", help="print the sorted execution edges as JSON")
    args = parser.parse_args()
    ranks, defense, pending, limits = manifest(ROOT)
    section = generate(ranks, defense)
    if args.generate:
        print(section, end="")
        return
    files, runtime, repo = sources(ROOT, ranks, pending, limits)
    edges = graph(files, ranks, defense, limits["retired"])
    config = (ROOT / ".goodfence/config.toml").read_bytes().decode("utf-8")
    wanted = tomllib.loads(section)["layers"]["forbid"]
    actual = tomllib.loads(config)["layers"]["forbid"]
    ids = {r["id"] for r in wanted}
    if section not in config or [r for r in actual if r["id"] in ids] != wanted:
        raise ValueError("generated architecture policy differs")
    if args.graph:
        print(json.dumps(edges))
    else:
        print(f"{len(files)} modules, {len(pending)} pending, "
              f"{len(edges['explicit'])} explicit and {len(edges['implicit'])} implicit edges, "
              f"0 inversions, 0 cycles, 0 LOC violations (runtime max {runtime}, repo max {repo})")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, SyntaxError, ImportError, KeyError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"architecture: {exc}")
