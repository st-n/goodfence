"""Remap policy keys for tracked file renames."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import replace
import os
import posixpath
from pathlib import Path
import re
import stat
from typing import Any

from goodfence.agent.safeio import UnsafePathError, layer_worktree_stat
from goodfence.clones import content_moves, detect_clones, family_id
from goodfence.cycles import compute_all_cycles
from goodfence.config_values import SHADER_LANGS
from goodfence.git_io import run_git_bytes
from goodfence.layer_config import is_layer_path, parse_layer_waivers
from goodfence.langs.registry import _ext_to_lang, scan_files
from goodfence.langs._cfamily import is_test_path
from goodfence.langs.cpp import _pkg_of as _cpp_pkg_of
from goodfence.langs.csharp import _csharp_module_info
from goodfence.langs.jsts import _pkg_of as _jsts_pkg_of
from goodfence.langs.mobile import _kotlin_pkg_mod, _swift_module_of
from goodfence.langs.python import _python_module_info
from goodfence.langs.rust import _crate_of, _is_test_rs, _rust_module_info
from goodfence.model import CloneFamily, LayerKey
from goodfence.policy_diff import REGULAR_MODES, PolicyBundle, is_layer_waiver


_RENAME_SCORE = re.compile(rb"R(?:09[0-9]|100)")
_JS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})
_SHADER_EXTS = _ext_to_lang(SHADER_LANGS)
_ENGINE_ROLES = _SHADER_EXTS.keys() | {".cs", ".asmdef", ".asmref", ".asmdef.meta"}


def _layer_path_role(path: str) -> str:
    name = posixpath.basename(path)
    ext = posixpath.splitext(name)[1].lower()
    if name == "Cargo.toml":
        return "cargo"
    if name == "__init__.py":
        return "python-package"
    if name.lower().endswith(".asmdef.meta"):
        return ".asmdef.meta"
    return "jsts" if ext in _JS_EXTS else ext or name


def _engine_compatible_pairs(pairs: dict[str, str]) -> dict[str, str]:
    # Keep explicit legacy endpoint mappings intact, including extensionless C++ headers.
    def role(path):
        value = _layer_path_role(path)
        return value if value in _ENGINE_ROLES else None
    destinations = Counter(pairs.values())
    return {a: b for a, b in pairs.items() if destinations[b] == 1 and role(a) == role(b)}


def _layer_diff_records(
    repo: Path, refs: list[str], *, renames: bool, paths: tuple[str, ...] = (),
) -> tuple[list[tuple[bytes, str, str, str, str]], str | None]:
    options = ["--raw", "-z", "--no-ext-diff", "--no-textconv", "--no-abbrev"]
    options.append("-M90%" if renames else "--no-renames")
    if renames and paths:
        options.append("-l0")  # A restricted probe must include inexact matches.
    rc, out, err = run_git_bytes(
        repo, ["--literal-pathspecs", "diff", *options, *refs, "--", *paths],
    )
    if rc:
        return [], err.decode(errors="replace").strip() or "cannot compare layer rename endpoints"
    if out and (not out.endswith(b"\0") or out.count(b"\0") > 300_000):
        return [], "invalid or excessive layer rename diff records"
    tokens = iter(out[:-1].split(b"\0") if out else ())
    records = []
    for meta in tokens:
        parts = meta.split()
        old = next(tokens, b"")
        if not meta.startswith(b":") or len(parts) != 5 or not old:
            return [], "malformed layer rename diff record"
        status = parts[-1]
        new = next(tokens, b"") if status.startswith((b"R", b"C")) else old
        if not new:
            return [], "truncated layer rename diff record"
        records.append((status, os.fsdecode(old), os.fsdecode(new), parts[0][1:].decode(), parts[1].decode()))
    return records, None


def _can_skip_rename_probes(repo, refs, pairs, deletions, additions):
    """Use empty Git rename diffs to rule out alternatives for a group of pairs."""
    if (len(pairs) < 2 or len(deletions) + len(additions) > 1024
            or sum(len(os.fsencode(p)) + 1 for p in deletions | additions) > 96 * 1024):
        return False
    old_paths, new_paths = map(set, zip(*pairs))
    if not old_paths <= deletions or not new_paths <= additions:
        return False

    def competing(left, right):
        if not left or not right:
            return False
        rows, error = _layer_diff_records(repo, refs, renames=True, paths=tuple(sorted(left | right)))
        return error is not None or any(_RENAME_SCORE.fullmatch(status) for status, *_ in rows)

    if competing(deletions - old_paths, new_paths) or competing(old_paths, additions - new_paths):
        return False

    # Distinct indices differ in at least one bit. Each probe compares the old
    # endpoints on one side of that bit with new endpoints on the other;
    # no chosen pair can mask a competing rename within those endpoints.
    for bit in range((len(pairs) - 1).bit_length()):
        zero, one = [], []
        for index, pair in enumerate(pairs):
            (one if index & (1 << bit) else zero).append(pair)
        if (competing({old for old, _ in zero}, {new for _, new in one})
                or competing({old for old, _ in one}, {new for _, new in zero})):
            # Git returns a matching, so a nonempty batch cannot identify all
            # ambiguous endpoints. Check each pair with its peer removed.
            return False
    return True


def collect_layer_rename_pairs(
    repo: Path, base_ref: str, head_ref: str | None = None, *, include_staged: bool = False,
) -> tuple[dict[str, str], str | None]:
    """Collect unambiguous Git R090–R100 pairs, comparing with the live worktree if no head is given."""
    refs = []
    for ref in (base_ref,) if head_ref is None else (base_ref, head_ref):
        rc, out, err = run_git_bytes(repo, ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{tree}}"])
        if rc or not re.fullmatch(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})\n", out):
            return {}, err.decode(errors="replace").strip() or f"cannot resolve tree for {ref!r}"
        refs.append(out.decode().strip())
    if head_ref is None:
        # Comparing a tree to the worktree sees both staged and unstaged changes.
        refs.insert(0, "--ita-visible-in-index" if include_staged else "--ita-invisible-in-index")
    rows, error = _layer_diff_records(repo, refs, renames=True)
    if error:
        return {}, error
    candidates = [
        (old, new) for status, old, new, old_mode, new_mode in rows
        if _RENAME_SCORE.fullmatch(status) and old_mode in REGULAR_MODES and new_mode in REGULAR_MODES
        and old != new and is_layer_path(old) and is_layer_path(new)
        and not any(p.split("/", 1)[0].lower() in (".goodfence", ".git") for p in (old, new))
        and _layer_path_role(old) == _layer_path_role(new)
    ]
    if not candidates:
        return {}, None
    old_counts = Counter(old for st, old, _, _, _ in rows if st.startswith((b"R", b"C")))
    new_counts = Counter(new for st, _, new, _, _ in rows if st.startswith((b"R", b"C")))
    raw, error = _layer_diff_records(repo, refs, renames=False)
    if error:
        return {}, error
    pools: dict[tuple[bytes, str], set[str]] = defaultdict(set)
    for status, path, _, old_mode, new_mode in raw:
        if (status == b"D" and old_mode in REGULAR_MODES) or (status == b"A" and new_mode in REGULAR_MODES):
            pools[status, _layer_path_role(path)].add(path)

    by_role = defaultdict(list)
    for old, new in candidates:
        if old_counts[old] != 1 or new_counts[new] != 1:
            continue
        if head_ref is None:
            try:
                old_stat, new_stat = (layer_worktree_stat(repo, path) for path in (old, new))
            except UnsafePathError:
                continue
            except OSError as exc:
                return {}, f"cannot validate layer rename paths: {exc}"
            if ((old_stat is not None and not stat.S_ISDIR(old_stat.st_mode))
                    or new_stat is None or not stat.S_ISREG(new_stat.st_mode)):
                continue
        by_role[_layer_path_role(old)].append((old, new))

    pairs = {}
    for role, members in by_role.items():
        deletions, additions = pools[b"D", role], pools[b"A", role]
        if head_ref is not None and _can_skip_rename_probes(repo, refs, members, deletions, additions):
            pairs.update(members)
            continue
        # Git chooses one pair even when several qualify. Remove the chosen peer
        # and ask the same diff engine whether another compatible peer qualifies.
        for old, new in members:
            for anchor, alternatives in ((old, additions - {new}), (new, deletions - {old})):
                if alternatives:
                    probe, error = _layer_diff_records(repo, refs, renames=True, paths=(anchor, *sorted(alternatives)))
                    if error:
                        return {}, error
                    if any(_RENAME_SCORE.fullmatch(status) and anchor in (a, b) for status, a, b, _, _ in probe):
                        break
            else:
                pairs[old] = new
    return pairs, None


def transport_layer_policy(
    bundle: PolicyBundle, pairs: dict[str, str],
) -> tuple[PolicyBundle, dict[LayerKey, LayerKey]]:
    """Transport target permissions, retaining original keys when transport would collide."""
    pairs = _engine_compatible_pairs(pairs)
    if not pairs:
        return bundle, {}
    from goodfence.layers import transport_layer_key

    coverage, _ = parse_layer_waivers(bundle.config.layer_rules, bundle.layer_edges, bundle.waivers_raw)
    keys = bundle.layer_edges | coverage.keys()
    moved = {key: new for key in keys if (new := transport_layer_key(key, pairs)) != key}
    if not moved:
        return bundle, {}
    incoming: dict[LayerKey, set[LayerKey]] = defaultdict(set)
    for key in keys:
        incoming[moved.get(key, key)].add(key)
    collisions = deque(k for sources in incoming.values() if len(sources) > 1 for k in sources)
    while collisions:
        key = collisions.popleft()
        if key in moved:
            del moved[key]
            collisions.extend(incoming[key] - {key})
    by_id = {wid: moved[key].canonical_json() for key, (wid, _, _) in coverage.items() if key in moved}
    return replace(
        bundle,
        layer_edges=frozenset(moved.get(key, key) for key in bundle.layer_edges),
        waivers_raw=[
            {**row, "symbol": by_id[row["id"].strip()]}
            if is_layer_waiver(row) and row["id"].strip() in by_id else row
            for row in bundle.waivers_raw
        ],
    ), moved


def has_legacy_rename_policy(bundle: PolicyBundle) -> bool:
    doc = bundle.baseline_doc or {}
    return bool(
        bundle.baseline_families or bundle.variants or doc.get("cycles") or doc.get("suppressions")
        or any(not is_layer_waiver(row) for row in bundle.waivers_raw)
    )


def _file_pkg_mod(rel: str, src: str, modules: dict[str, tuple[str, str]]) -> tuple[str | None, str | None]:
    ext = posixpath.splitext(rel)[1].lower()
    if ext in (".py", ".cs"):
        return modules.get(rel, (None, None))
    if ext in _SHADER_EXTS:
        return f"{_SHADER_EXTS[ext]}:workspace", rel
    if ext == ".rs" and not _is_test_rs(rel):
        crate, _ = _crate_of(rel)
        return f"rust:{crate}", None
    if ext in (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp") and not is_test_path(rel):
        return _cpp_pkg_of(rel), rel
    if ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs") and not is_test_path(rel):
        return _jsts_pkg_of(rel), rel
    if ext in (".kt", ".kts", ".swift") and not is_test_path(rel):
        if ext == ".swift":
            mod = _swift_module_of(rel)
            return f"swift:{mod}", mod
        return _kotlin_pkg_mod(rel, src)
    return None, None


_Module = tuple[str, str]


def _rename_info(files: dict[str, str], extensions: set[str]) -> tuple[dict[str, str], dict[str, list[_Module]]]:
    modules = _python_module_info({k: v for k, v in files.items() if k.lower().endswith(".py")})
    if ".cs" in extensions:
        modules.update(_csharp_module_info(files))
    nodes = _rust_module_info(files) if ".rs" in extensions else {}
    packages = {}
    for rel, src in files.items():
        pkg, mod = _file_pkg_mod(rel, src, modules)
        if pkg:
            packages[rel] = pkg
            if mod:
                lang = pkg.split(":", 1)[0]
                graph = f"{lang}:workspace" if lang in ("swift", "kotlin") else pkg
                nodes[rel] = [(graph, mod)]
    return packages, nodes


def _cycle_packages(
    old: dict[str, list[_Module]], new: dict[str, list[_Module]], moves: dict[str, str], packages: dict[str, str],
) -> dict[str, str]:
    graphs = {p: n for p, n in packages.items() if not p.startswith(("swift:", "kotlin:", "rust:"))}
    # A Rust graph belongs to a Cargo root. Its key may change on a crate or binary rename.
    def rust_roots(nodes: dict[str, list[_Module]]) -> dict[str, str]:
        return {path: pkg for path, ids in nodes.items() for pkg, mod in ids
                if mod == "crate" and pkg.startswith("rust:")}

    before, after = rust_roots(old), rust_roots(new)
    old_keys, new_keys = set(before.values()), set(after.values())
    for path, pkg in before.items():
        new_path = moves.get(path, path)
        old_crate = f"rust:{_crate_of(path)[0]}"
        if packages.get(old_crate, old_crate) != f"rust:{_crate_of(new_path)[0]}":
            continue
        npkg = after.get(new_path)
        if npkg and pkg not in new_keys and npkg not in old_keys:
            graphs[pkg] = npkg
    return graphs


def _module_renames(
    old: dict[str, list[_Module]], new: dict[str, list[_Module]], moves: dict[str, str], graphs: dict[str, str],
) -> dict[_Module, _Module]:
    # Match disappearing nodes to newly introduced nodes with the same set of source files.
    def owners(nodes: dict[str, list[_Module]]) -> dict[_Module, set[str]]:
        result: dict[_Module, set[str]] = defaultdict(set)
        for path, identities in nodes.items():
            for node in identities:
                result[node].add(path)
        return result

    before, after = owners(old), owners(new)
    old_groups: dict[tuple[str, frozenset[str]], set[str]] = defaultdict(set)
    new_groups: dict[tuple[str, frozenset[str]], set[str]] = defaultdict(set)
    for pkg, mod in before.keys() - after.keys():
        paths = before[pkg, mod]
        if not moves.keys().isdisjoint(paths):
            old_groups[pkg, frozenset(moves.get(p, p) for p in paths)].add(mod)
    destinations = set(moves.values())
    for pkg, mod in after.keys() - before.keys():
        # Newly added files can join a renamed namespace without supplying rename evidence.
        paths = frozenset(p for p in after[pkg, mod] if p in destinations or p in old)
        new_groups[pkg, paths].add(mod)

    result = {}
    for (pkg, paths), mods in old_groups.items():
        npkg = graphs.get(pkg, pkg)
        targets = new_groups.get((npkg, paths), set())
        if not targets:
            continue
        # Inline Rust descendants share a file. Preserve their suffix below the renamed file module.
        base = min(mods, key=len)
        nbase = min(targets, key=len)
        if any(m != base and not m.startswith(base + "::") for m in mods):
            continue
        if any(m != nbase and not m.startswith(nbase + "::") for m in targets):
            continue
        for mod in mods:
            nmod = nbase + mod[len(base):]
            if nmod in targets and nmod != mod:
                result[pkg, mod] = npkg, nmod
    return result


def _remap_member(member: str, rename_map: dict[str, str]) -> str:
    if "::" not in member:
        return rename_map.get(member, member)
    rel, rest = member.split("::", 1)
    return f"{rename_map.get(rel, rel)}::{rest}"


def _remap_suppression_caps(
    caps: dict[str, int], rename_map: dict[str, str], files_old: dict[str, str],
    old_packages: dict[str, str], new_packages: dict[str, str], pkg_rename: dict[str, str],
) -> dict[str, int]:
    # Debit original caps so incoming transfers cannot fund another move in the same diff.
    remaining = dict(caps)
    remapped: Counter[str] = Counter()
    for old_p, new_p in sorted(rename_map.items()):
        opkg, npkg = old_packages.get(old_p), new_packages.get(new_p)
        if not opkg or not npkg or opkg == npkg or opkg in pkg_rename or remaining.get(opkg, 0) <= 0:
            continue
        hits = scan_files({old_p: files_old[old_p]}).suppressions
        if hits:
            delta = min(len(hits), remaining[opkg])
            remaining[opkg] -= delta
            remapped[npkg] += delta
    for pkg, cap in remaining.items():
        remapped[pkg_rename.get(pkg, pkg)] += cap
    return dict(remapped)


def _directory_move_prefix(old: str, new: str) -> tuple[str, str] | None:
    src, dst = old.split("/"), new.split("/")
    matched = False
    while src and dst and src[-1] == dst[-1]:
        src.pop()
        dst.pop()
        matched = True
    if matched and src and dst:
        return "/".join(src) + "/", "/".join(dst) + "/"
    return None


def remap_policy_for_renames(
    bundle: PolicyBundle,
    rename_map: dict[str, str],
    files_old: dict[str, str],
    files_new: dict[str, str],
    *, snapshots=None,
) -> PolicyBundle:
    """Transport protected keys, requiring content proof for clone members."""
    rename_map = _engine_compatible_pairs(rename_map)
    verified = {}
    if bundle.baseline_families or bundle.variants:
        before, after = snapshots or (scan_files(files_old), scan_files(files_new))
        verified, stable = content_moves(before.functions, after.functions, files_old, files_new, _layer_path_role)
        # A similarity match must never preempt a content-proven destination.
        destinations = set(verified.values())
        rename_map = {a: b for a, b in rename_map.items() if b not in destinations} | verified
    if not rename_map or not bundle.present:
        return bundle

    extensions = {posixpath.splitext(p)[1].lower() for pair in rename_map.items() for p in pair}
    old_packages, old_nodes = _rename_info(files_old, extensions)
    new_packages, new_nodes = _rename_info(files_new, extensions)

    old_pkg_files: dict[str, set[str]] = defaultdict(set)
    new_pkg_files: dict[str, set[str]] = defaultdict(set)
    for path, pkg in old_packages.items():
        old_pkg_files[pkg].add(path)
    for path, pkg in new_packages.items():
        new_pkg_files[pkg].add(path)

    pkg_targets: dict[str, set[str]] = defaultdict(set)
    module_moves = dict(rename_map)
    for old_p, new_p in rename_map.items():
        opkg, npkg = old_packages.get(old_p), new_packages.get(new_p)
        if opkg and npkg and opkg != npkg:
            pkg_targets[opkg].add(npkg)

    pkg_rename: dict[str, str] = {}
    for opkg, tgts in pkg_targets.items():
        if len(tgts) != 1:
            continue
        npkg = next(iter(tgts))
        old_files = old_pkg_files.get(opkg, set())
        if not old_files or new_pkg_files.get(opkg):
            continue
        if all(new_packages.get(rename_map.get(f, "")) == npkg for f in old_files):
            pkg_rename[opkg] = npkg
            continue
        # Whole-package directory move where small files updated absolute self-imports (below -M90%):
        # verify a consistent directory prefix pair from R90+ renamed files and exact subpath match in npkg.
        prefixes = {_directory_move_prefix(f, rename_map[f]) for f in old_files if f in rename_map}
        if len(prefixes) == 1 and None not in prefixes:
            old_pref, new_pref = next(iter(prefixes))
            npkg_set = new_pkg_files.get(npkg, set())
            if all(
                new_packages.get(rename_map[f]) == npkg if f in rename_map
                else f.startswith(old_pref) and (new_pref + f[len(old_pref) :]) in npkg_set
                for f in old_files
            ):
                pkg_rename[opkg] = npkg
                for f in old_files:
                    if f not in rename_map and f.startswith(old_pref):
                        module_moves[f] = new_pref + f[len(old_pref) :]
    rename_map = _engine_compatible_pairs(module_moves)
    graph_rename = _cycle_packages(old_nodes, new_nodes, module_moves, pkg_rename)
    mod_rename = _module_renames(old_nodes, new_nodes, module_moves, graph_rename)
    for opkg, npkg in pkg_rename.items():
        if opkg.startswith("python:") and npkg.startswith("python:"):
            mod_rename.setdefault((opkg, opkg.split(":", 1)[1]), (npkg, npkg.split(":", 1)[1]))

    if verified:
        def components(snapshot, moves):
            return {frozenset(moves.get((pkg, node), (pkg, node)) for node in scc)
                    for pkg, summary in compute_all_cycles(snapshot.graphs).items() for scc in summary.sccs}
        if components(before, mod_rename) != components(after, {}):
            verified = {}

    proven = {f.members for f in detect_clones(before.functions, detector=bundle.detector)} if verified else set()
    fam_id_map: dict[str, str] = {}
    new_fams: list[CloneFamily] = []
    unproven_clone_move = False
    for fam in bundle.baseline_families:
        remapped_members = tuple(sorted(_remap_member(m, verified) for m in fam.members))
        if (remapped_members != fam.members and fam.members in proven
                and all(m in stable or m.split("::", 1)[0] in verified for m in fam.members)):
            new_id = family_id(remapped_members)
            fam_id_map[fam.id] = new_id
            new_fams.append(CloneFamily(new_id, fam.tokens, remapped_members))
        else:
            # Pre-existing stale rows are unrelated. A newly displaced member needs proof.
            for member in fam.members:
                path = member.partition("::")[0]
                if path in files_old and path not in files_new:
                    unproven_clone_move = True
            new_fams.append(fam)

    new_bl_doc: dict[str, Any] | None = None
    if bundle.baseline_doc is not None:
        new_bl_doc = dict(bundle.baseline_doc)
        new_bl_doc["suppressions"] = _remap_suppression_caps(
            new_bl_doc.get("suppressions") or {}, rename_map, files_old, old_packages, new_packages, pkg_rename,
        )

        remapped_cyc: dict[str, dict[str, Any]] = {}
        for pkg, entry in (bundle.baseline_doc.get("cycles") or {}).items():
            npkg = graph_rename.get(pkg, pkg)
            old_py_top = pkg.split(":", 1)[1] if pkg.startswith("python:") else None
            new_py_top = npkg.split(":", 1)[1] if npkg.startswith("python:") else None

            def _map_mods(mods: Any) -> list[str]:
                out_m: list[str] = []
                for mod in mods:
                    mapped = mod_rename.get((pkg, mod))
                    if mapped is not None and mapped[0] == npkg:
                        out_m.append(mapped[1])
                    elif old_py_top and new_py_top and old_py_top != new_py_top and mod.startswith(old_py_top + "."):
                        out_m.append(new_py_top + mod[len(old_py_top) :])
                    else:
                        out_m.append(mod)
                return out_m

            ac_list = _map_mods(entry.get("acyclic", ()))
            has_cyc_key = "cyclic" in entry
            cyc_list = _map_mods(entry.get("cyclic", ())) if has_cyc_key else []
            if npkg in remapped_cyc:
                prev = remapped_cyc[npkg]
                prev["modules"] = int(prev["modules"]) + int(entry["modules"])
                prev["in_cycle"] = int(prev["in_cycle"]) + int(entry["in_cycle"])
                prev["acyclic"] = sorted(set(prev["acyclic"]) | set(ac_list))
                if has_cyc_key or "cyclic" in prev:
                    prev["cyclic"] = sorted(set(prev.get("cyclic", ())) | set(cyc_list))
            else:
                rec: dict[str, Any] = {
                    "modules": int(entry["modules"]),
                    "in_cycle": int(entry["in_cycle"]),
                    "acyclic": sorted(set(ac_list)),
                }
                if has_cyc_key:
                    rec["cyclic"] = sorted(set(cyc_list))
                remapped_cyc[npkg] = rec
        new_bl_doc["cycles"] = remapped_cyc

    new_vars = []
    for vr in bundle.variants:
        nvr = dict(vr)
        nvr["members"] = [_remap_member(m, verified) for m in vr["members"]]
        if isinstance(vr.get("parity"), str) and vr["parity"] in rename_map:
            nvr["parity"] = rename_map[vr["parity"]]
        new_vars.append(nvr)

    cycle_symbols = {f"{op}::{om}": f"{np}::{nm}" for (op, om), (np, nm) in mod_rename.items()}
    new_waivers = []
    for w in bundle.waivers_raw:
        if is_layer_waiver(w):
            new_waivers.append(w)
            continue
        nw = dict(w)
        sym = nw.get("symbol")
        if isinstance(sym, str):
            if sym in rename_map:
                nw["symbol"] = rename_map[sym]
            elif sym in fam_id_map:
                nw["symbol"] = fam_id_map[sym]
            elif sym.startswith("suppressions."):
                op = sym.removeprefix("suppressions.")
                if op in pkg_rename:
                    nw["symbol"] = f"suppressions.{pkg_rename[op]}"
            elif "::" in sym:
                nw["symbol"] = cycle_symbols.get(sym, sym)
        new_waivers.append(nw)

    return replace(
        bundle,
        baseline_doc=new_bl_doc,
        baseline_families=new_fams,
        unproven_clone_move=unproven_clone_move,
        variants=new_vars,
        waivers_raw=new_waivers,
    )
