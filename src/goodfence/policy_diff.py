"""Policy bundle loading, case-alias checks, rename remapping, policy diff, and bootstrap verification."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import datetime
import hashlib
import os
import posixpath
import stat
import tomllib
from pathlib import Path
from typing import Any

from goodfence.agent.safeio import open_dir_nofollow
from goodfence.baseline import (
    BASELINE_REL,
    VARIANTS_REL,
    WAIVERS_REL,
    cycle_summaries_to_dict,
    parse_baseline_toml,
    parse_variants_toml,
)
from goodfence.clones import _variant_row_key
from goodfence.config import CONFIG_REL, GoodfenceConfig, parse_config
from goodfence.git_io import list_tree_entries, read_blobs_batch, run_git, run_git_bytes
from goodfence.langs import resolve_langs, scan_files
from goodfence.langs._cfamily import is_test_path
from goodfence.langs.cpp import _pkg_of as _cpp_pkg_of
from goodfence.langs.csharp import _csharp_module_info
from goodfence.langs.jsts import _pkg_of as _jsts_pkg_of
from goodfence.langs.mobile import _kotlin_pkg_mod, _swift_module_of
from goodfence.langs.python import _python_module_info
from goodfence.langs.rust import _crate_of, _is_test_rs, _rust_module_info
from goodfence.model import CloneFamily, CycleSummary, Finding

POLICY_FILES: tuple[str, ...] = (CONFIG_REL, BASELINE_REL, VARIANTS_REL, WAIVERS_REL)
POLICY_FILE_SET: frozenset[str] = frozenset(POLICY_FILES)
POLICY_BASENAMES: frozenset[str] = frozenset(posixpath.basename(p) for p in POLICY_FILES)
REGULAR_MODES: frozenset[str] = frozenset({"100644", "100755"})


@dataclass(frozen=True)
class PolicyBundle:
    """Parsed 4-file `.goodfence/` policy snapshot with canonical SHA-256 digest."""

    present: bool
    has_baseline: bool
    config_text: str | None
    baseline_text: str | None
    variants_text: str | None
    waivers_text: str | None
    config: GoodfenceConfig
    baseline_doc: dict[str, Any] | None
    baseline_families: list[CloneFamily]
    variants: list[dict[str, Any]]
    waivers_raw: list[dict[str, Any]]
    errors: tuple[Finding, ...]
    digest: str
    waiver_indices: tuple[int, ...] = ()


@dataclass(frozen=True)
class PolicyDiff:
    """AST/effective-value comparison between protected policy `pT` and proposed policy `pP`."""

    loosened: tuple[str, ...]
    tightened: tuple[str, ...]
    changed_files: tuple[str, ...]


def _compute_policy_digest(blobs: dict[str, str | None]) -> str:
    h = hashlib.sha256()
    for rel in POLICY_FILES:
        txt = blobs.get(rel)
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        if txt is None:
            h.update(b"ABSENT\x00")
        else:
            raw = txt.encode("utf-8")
            h.update(f"PRESENT:{len(raw)}:".encode("ascii"))
            h.update(raw)
            h.update(b"\x00")
    return h.hexdigest()


def _parse_waivers_raw(waivers_text: str | None) -> tuple[list[dict[str, Any]], tuple[int, ...], list[Finding]]:
    if waivers_text is None:
        return [], (), []
    try:
        doc = tomllib.loads(waivers_text)
    except Exception as exc:
        return [], (), [Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, WAIVERS_REL, "valid TOML", str(exc), anchor=f"{WAIVERS_REL}\x00toml")]
    if not isinstance(doc, dict):
        return [], (), [Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, WAIVERS_REL, "TOML table", "non-table root", anchor=f"{WAIVERS_REL}\x00root")]
    entries = doc.get("waiver", [])
    if not isinstance(entries, list):
        return [], (), [
            Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, "waiver", "array of tables", type(entries).__name__, anchor=f"{WAIVERS_REL}\x00waiver")
        ]
    rows: list[dict[str, Any]] = []
    indices: list[int] = []
    errors: list[Finding] = []
    for idx, row in enumerate(entries):
        if not isinstance(row, dict):
            errors.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, f"waiver[{idx}]", "table", type(row).__name__, anchor=f"{idx}\x00")
            )
            continue
        rows.append(dict(row))
        indices.append(idx)
    return rows, tuple(indices), errors


def _build_policy_bundle(blobs: dict[str, str | None], read_errors: tuple[Finding, ...] = ()) -> PolicyBundle:
    cfg_txt = blobs.get(CONFIG_REL)
    bl_txt = blobs.get(BASELINE_REL)
    var_txt = blobs.get(VARIANTS_REL)
    wav_txt = blobs.get(WAIVERS_REL)
    present = bool(read_errors) or any(v is not None for v in (cfg_txt, bl_txt, var_txt, wav_txt))
    errors = list(read_errors)

    cfg = GoodfenceConfig()
    if cfg_txt is not None:
        parsed_cfg, cfg_err = parse_config(cfg_txt)
        if cfg_err or parsed_cfg is None:
            errors.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", CONFIG_REL, 1, CONFIG_REL, "valid config", cfg_err or "invalid", anchor=f"{CONFIG_REL}\x00parse")
            )
        else:
            cfg = parsed_cfg

    bl_doc: dict[str, Any] | None = None
    bl_fams: list[CloneFamily] = []
    if bl_txt is not None:
        pdoc, pfams, berr = parse_baseline_toml(bl_txt)
        if berr or pdoc is None or pfams is None:
            errors.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", BASELINE_REL, 1, BASELINE_REL, "valid TOML", berr or "invalid", anchor=f"{BASELINE_REL}\x00parse")
            )
        else:
            bl_doc = pdoc
            bl_fams = pfams

    variants: list[dict[str, Any]] = []
    if var_txt is not None:
        pvars, verr = parse_variants_toml(var_txt)
        if verr or pvars is None:
            errors.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", VARIANTS_REL, 1, VARIANTS_REL, "valid TOML", verr or "invalid", anchor=f"{VARIANTS_REL}\x00parse")
            )
        else:
            variants = pvars

    waivers_raw, wav_indices, wav_errs = _parse_waivers_raw(wav_txt)
    errors.extend(wav_errs)

    return PolicyBundle(
        present=present,
        has_baseline=bl_txt is not None,
        config_text=cfg_txt,
        baseline_text=bl_txt,
        variants_text=var_txt,
        waivers_text=wav_txt,
        config=cfg,
        baseline_doc=bl_doc,
        baseline_families=bl_fams,
        variants=variants,
        waivers_raw=waivers_raw,
        errors=tuple(errors),
        digest=_compute_policy_digest(blobs),
        waiver_indices=wav_indices,
    )


def check_tree_policy_aliases(repo: Path, tree_or_rev: str) -> tuple[list[Finding], str | None]:
    """Rejects case-folded `.goodfence` aliases and non-regular policy files (symlinks) in git tree `tree_or_rev`."""
    entries, err = list_tree_entries(repo, tree_or_rev)
    if err is not None:
        return [], err
    findings: list[Finding] = []
    seen_alias: set[str] = set()
    for mode, obj_type, _oid, rel in entries:
        parts = rel.split("/")
        top = parts[0]
        if top.casefold() == ".goodfence" and top != ".goodfence":
            if top not in seen_alias:
                seen_alias.add(top)
                findings.append(
                    Finding(
                        "HARD FAIL", "goodfence-policy-alias", rel, 1, top,
                        "exact `.goodfence` directory only", f"case-folding alias `{top}`",
                        "case-insensitive filesystems alias `.goodfence`; remove conflicting path",
                        anchor=f"alias\x00{top}",
                    )
                )
            continue
        if top == ".goodfence":
            if obj_type != "blob" or mode not in REGULAR_MODES:
                findings.append(
                    Finding(
                        "HARD FAIL", "goodfence-policy-alias", rel, 1, rel,
                        "regular file (100644/100755)", f"mode={mode} type={obj_type}",
                        "policy files must be regular files (symlinks and submodules refused)",
                        anchor=f"nonreg\x00{rel}",
                    )
                )
            if len(parts) == 2 and parts[1].casefold() in POLICY_BASENAMES and parts[1] not in POLICY_BASENAMES:
                findings.append(
                    Finding(
                        "HARD FAIL", "goodfence-policy-alias", rel, 1, parts[1],
                        "exact lowercase policy filename", f"case-folding alias `{rel}`",
                        "remove case-folded policy file alias",
                        anchor=f"alias\x00{rel}",
                    )
                )
    return findings, None


def check_worktree_policy_aliases(repo: Path) -> list[Finding]:
    """Rejects case-folded `.goodfence` aliases and symlinked `.goodfence` dir or policy files in the working tree."""
    findings: list[Finding] = []
    try:
        for entry in sorted(os.scandir(repo), key=lambda e: e.name):
            if entry.name.casefold() == ".goodfence" and entry.name != ".goodfence":
                findings.append(
                    Finding(
                        "HARD FAIL", "goodfence-policy-alias", entry.name, 1, entry.name,
                        "exact `.goodfence` directory only", f"case-folding alias `{entry.name}`",
                        "remove case-folded `.goodfence` alias",
                        anchor=f"alias\x00{entry.name}",
                    )
                )
    except OSError as exc:
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-policy-alias", ".", 1, ".goodfence",
                "readable repository root", exc.strerror or type(exc).__name__,
                "cannot inspect repository root for case-folded `.goodfence` aliases",
                anchor="unreadable\x00.",
            )
        )

    goodfence_dir = repo / ".goodfence"
    if goodfence_dir.is_symlink():
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-policy-alias", ".goodfence", 1, ".goodfence",
                "regular directory", "symlink", "`.goodfence` directory must not be a symlink",
                anchor="nonreg\x00.goodfence",
            )
        )
        return findings

    if goodfence_dir.is_dir():
        try:
            for entry in sorted(os.scandir(goodfence_dir), key=lambda e: e.name):
                rel = f".goodfence/{entry.name}"
                st = os.lstat(entry.path)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    findings.append(
                        Finding(
                            "HARD FAIL", "goodfence-policy-alias", rel, 1, rel,
                            "regular file", "symlink" if stat.S_ISLNK(st.st_mode) else "non-regular entry",
                            "policy files must be regular files",
                            anchor=f"nonreg\x00{rel}",
                        )
                    )
                if entry.name.casefold() in POLICY_BASENAMES and entry.name not in POLICY_BASENAMES:
                    findings.append(
                        Finding(
                            "HARD FAIL", "goodfence-policy-alias", rel, 1, entry.name,
                            "exact lowercase policy filename", f"case-folding alias `{rel}`",
                            "remove case-folded policy file alias",
                            anchor=f"alias\x00{rel}",
                        )
                    )
        except OSError as exc:
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-policy-alias", ".goodfence", 1, ".goodfence",
                    "readable `.goodfence` directory", exc.strerror or type(exc).__name__,
                    "cannot inspect `.goodfence` directory for symlinks or case-folded aliases",
                    anchor="unreadable\x00.goodfence",
                )
            )
    return findings


def load_policy_from_tree(repo: Path, tree_or_rev: str) -> tuple[PolicyBundle | None, str | None]:
    """Loads and parses the 4 policy files from git commit or tree `tree_or_rev` in one batched lookup."""
    rc, out_b, err_b = run_git_bytes(repo, ["ls-tree", "-z", tree_or_rev, "--", *POLICY_FILES])
    if rc != 0:
        v_rc, _, v_err = run_git(repo, ["rev-parse", "--verify", f"{tree_or_rev}^{{object}}"])
        if v_rc != 0:
            return None, f"invalid revision `{tree_or_rev}`: {v_err.strip()}"
        return None, err_b.decode("utf-8", errors="replace").strip() or f"git ls-tree failed for `{tree_or_rev}`"

    wanted: list[tuple[str, str]] = []
    extra_errors: list[Finding] = []
    for rec in out_b.split(b"\x00"):
        if not rec:
            continue
        tab_idx = rec.find(b"\t")
        if tab_idx == -1:
            continue
        meta = rec[:tab_idx].decode("ascii", errors="replace").split()
        if len(meta) < 3:
            continue
        mode, obj_type, oid = meta[0], meta[1], meta[2]
        rel = rec[tab_idx + 1 :].decode("utf-8", errors="replace")
        if rel not in POLICY_FILE_SET:
            continue
        if obj_type != "blob" or mode not in REGULAR_MODES:
            extra_errors.append(
                Finding(
                    "HARD FAIL", "goodfence-policy-alias", rel, 1, rel,
                    "regular file (100644/100755)", f"mode={mode} type={obj_type}",
                    "policy files must be regular files (symlinks and submodules refused)",
                    anchor=f"nonreg\x00{rel}",
                )
            )
            continue
        wanted.append((rel, oid))

    raw_blobs: dict[str, bytes] = {}
    if wanted:
        raw_blobs, blob_err = read_blobs_batch(repo, [oid for _, oid in wanted])
        if blob_err is not None:
            return None, blob_err

    blobs: dict[str, str | None] = {rel: None for rel in POLICY_FILES}
    for rel, oid in wanted:
        if oid not in raw_blobs:
            return None, f"missing git blob `{oid}` for `{rel}`"
        blobs[rel] = raw_blobs[oid].decode("utf-8", errors="replace")

    bundle = _build_policy_bundle(blobs)
    if extra_errors:
        return (
            PolicyBundle(
                present=True,
                has_baseline=bundle.has_baseline,
                config_text=bundle.config_text,
                baseline_text=bundle.baseline_text,
                variants_text=bundle.variants_text,
                waivers_text=bundle.waivers_text,
                config=bundle.config,
                baseline_doc=bundle.baseline_doc,
                baseline_families=bundle.baseline_families,
                variants=bundle.variants,
                waivers_raw=bundle.waivers_raw,
                errors=tuple(extra_errors) + bundle.errors,
                digest=bundle.digest,
                waiver_indices=bundle.waiver_indices,
            ),
            None,
        )
    return bundle, None


def read_worktree_policy_file(repo: Path, rel: str) -> tuple[bytes | None, str | None]:
    """Reads policy bytes and their Git-style mode from the same descriptor."""
    parent, name = rel.split("/")
    try:
        dir_fd = open_dir_nofollow(repo, (parent,))
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode):
                return None, "120000" if stat.S_ISLNK(st.st_mode) else "other"
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            with os.fdopen(os.open(name, flags, dir_fd=dir_fd), "rb") as stream:
                st = os.fstat(stream.fileno())
                if not stat.S_ISREG(st.st_mode):
                    return None, "other"
                return stream.read(), "100755" if st.st_mode & 0o111 else "100644"
        finally:
            os.close(dir_fd)
    except FileNotFoundError:
        return None, None


def policy_pin_entry(raw: bytes | None, mode: str | None) -> dict[str, Any]:
    return {"present": mode is not None, "mode": mode, "sha256": hashlib.sha256(raw).hexdigest() if raw is not None else None}


def load_policy_from_worktree(
    repo: Path, *, pin_snapshot: dict[str, dict[str, Any]] | None = None,
) -> PolicyBundle:
    """Loads and parses the 4 policy files from the local working tree (refusing symlinks)."""
    blobs: dict[str, str | None] = {}
    errors: list[Finding] = []
    for rel in POLICY_FILES:
        try:
            raw, mode = read_worktree_policy_file(repo, rel)
            if pin_snapshot is not None:
                pin_snapshot[rel] = policy_pin_entry(raw, mode)
            if raw is not None:
                blobs[rel] = raw.decode("utf-8")
        except (UnicodeDecodeError, OSError) as exc:
            errors.append(Finding(
                "HARD FAIL", "goodfence-baseline-invalid", rel, 1, rel,
                "readable UTF-8 policy file", f"{rel}: cannot read policy file: {exc}", anchor=f"{rel}\x00read",
            ))
    return _build_policy_bundle(blobs, tuple(errors))


def _baseline_warn_limit(bundle: PolicyBundle) -> int:
    limits = (bundle.baseline_doc or {}).get("limits") or {}
    val = limits.get("warn_lines")
    return val if (isinstance(val, int) and not isinstance(val, bool) and val > 0) else bundle.config.warn_lines


def _baseline_fail_limit(bundle: PolicyBundle) -> int:
    limits = (bundle.baseline_doc or {}).get("limits") or {}
    val = limits.get("hard_fail_lines")
    return val if (isinstance(val, int) and not isinstance(val, bool) and val > 0) else bundle.config.fail_lines


def effective_warn_lines(bundle: PolicyBundle) -> int:
    return min(bundle.config.warn_lines, _baseline_warn_limit(bundle))


def effective_fail_lines(bundle: PolicyBundle) -> int:
    return min(bundle.config.fail_lines, _baseline_fail_limit(bundle))


def _file_pkg_mod(rel: str, src: str, modules: dict[str, tuple[str, str]]) -> tuple[str | None, str | None]:
    ext = posixpath.splitext(rel)[1].lower()
    if ext in (".py", ".cs"):
        return modules.get(rel, (None, None))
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
        return {path: pkg for path, ids in nodes.items() for pkg, mod in ids if mod == "crate" and pkg.startswith("rust:")}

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
) -> PolicyBundle:
    """Applies a `git diff -M90%` file rename map to `pT` keys before comparing or evaluating."""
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
    graph_rename = _cycle_packages(old_nodes, new_nodes, module_moves, pkg_rename)
    mod_rename = _module_renames(old_nodes, new_nodes, module_moves, graph_rename)
    for opkg, npkg in pkg_rename.items():
        if opkg.startswith("python:") and npkg.startswith("python:"):
            mod_rename.setdefault((opkg, opkg.split(":", 1)[1]), (npkg, npkg.split(":", 1)[1]))

    fam_id_map: dict[str, str] = {}
    new_fams: list[CloneFamily] = []
    for fam in bundle.baseline_families:
        remapped_members = tuple(sorted(_remap_member(m, rename_map) for m in fam.members))
        if remapped_members != fam.members:
            new_id = "cf-" + hashlib.blake2s("\n".join(remapped_members).encode("utf-8", errors="surrogateescape"), digest_size=4).hexdigest()
            fam_id_map[fam.id] = new_id
            new_fams.append(CloneFamily(new_id, fam.tokens, remapped_members))
        else:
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
        nvr["members"] = [_remap_member(m, rename_map) for m in vr["members"]]
        if isinstance(vr.get("parity"), str) and vr["parity"] in rename_map:
            nvr["parity"] = rename_map[vr["parity"]]
        new_vars.append(nvr)

    cycle_symbols = {f"{op}::{om}": f"{np}::{nm}" for (op, om), (np, nm) in mod_rename.items()}
    new_waivers = []
    for w in bundle.waivers_raw:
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

    return PolicyBundle(
        present=bundle.present,
        has_baseline=bundle.has_baseline,
        config_text=bundle.config_text,
        baseline_text=bundle.baseline_text,
        variants_text=bundle.variants_text,
        waivers_text=bundle.waivers_text,
        config=bundle.config,
        baseline_doc=new_bl_doc,
        baseline_families=new_fams,
        variants=new_vars,
        waivers_raw=new_waivers,
        errors=bundle.errors,
        digest=bundle.digest,
        waiver_indices=bundle.waiver_indices,
    )


def diff_policies(
    old: PolicyBundle,
    new: PolicyBundle,
    *,
    existing_pkgs: set[str] | None = None,
    existing_mods: dict[str, set[str]] | None = None,
    changed_policy_files: tuple[str, ...] = (),
) -> PolicyDiff:
    """Compares parsed effective values of `old` (target) vs `new` (proposed) policy bundles."""
    loosened: list[str] = []
    tightened: list[str] = []

    oc, nc = old.config, new.config
    if oc.mode != nc.mode:
        loosened.append(f"config.mode changed ({oc.mode} -> {nc.mode})")
    if oc.target != nc.target:
        loosened.append(f"config.target changed ({oc.target!r} -> {nc.target!r})")

    old_langs = set(resolve_langs(oc.languages if isinstance(oc.languages, str) else list(oc.languages)))
    new_langs = set(resolve_langs(nc.languages if isinstance(nc.languages, str) else list(nc.languages)))
    for lang in sorted(old_langs - new_langs):
        loosened.append(f"config.languages removed `{lang}`")
    for lang in sorted(new_langs - old_langs):
        tightened.append(f"config.languages added `{lang}`")

    for field_name, old_vals, new_vals in (
        ("exclude_dirs", set(oc.exclude_dirs), set(nc.exclude_dirs)),
        ("generated_globs", set(oc.generated_globs), set(nc.generated_globs)),
        ("vendor_globs", set(oc.vendor_globs), set(nc.vendor_globs)),
    ):
        for item in sorted(new_vals - old_vals):
            loosened.append(f"config.{field_name} added `{item}`")
        for item in sorted(old_vals - new_vals):
            tightened.append(f"config.{field_name} removed `{item}`")

    if nc.warn_lines > oc.warn_lines:
        loosened.append(f"config.size.warn_lines raised ({oc.warn_lines} -> {nc.warn_lines})")
    elif nc.warn_lines < oc.warn_lines:
        tightened.append(f"config.size.warn_lines lowered ({oc.warn_lines} -> {nc.warn_lines})")
    if nc.fail_lines > oc.fail_lines:
        loosened.append(f"config.size.fail_lines raised ({oc.fail_lines} -> {nc.fail_lines})")
    elif nc.fail_lines < oc.fail_lines:
        tightened.append(f"config.size.fail_lines lowered ({oc.fail_lines} -> {nc.fail_lines})")

    for lang in sorted(set(oc.cycles_gate) - set(nc.cycles_gate)):
        loosened.append(f"config.cycles.gate removed `{lang}`")
    for lang in sorted(set(nc.cycles_gate) - set(oc.cycles_gate)):
        tightened.append(f"config.cycles.gate added `{lang}`")

    if old.has_baseline and not new.has_baseline:
        loosened.append("baseline.toml deleted")
    elif old.baseline_doc is not None and new.baseline_doc is not None:
        obw, nbw = _baseline_warn_limit(old), _baseline_warn_limit(new)
        obf, nbf = _baseline_fail_limit(old), _baseline_fail_limit(new)
        if nbw > obw:
            loosened.append(f"baseline.limits.warn_lines raised ({obw} -> {nbw})")
        elif nbw < obw:
            tightened.append(f"baseline.limits.warn_lines lowered ({obw} -> {nbw})")
        if nbf > obf:
            loosened.append(f"baseline.limits.hard_fail_lines raised ({obf} -> {nbf})")
        elif nbf < obf:
            tightened.append(f"baseline.limits.hard_fail_lines lowered ({obf} -> {nbf})")
        if effective_warn_lines(new) > effective_warn_lines(old):
            loosened.append(f"effective warn_lines raised ({effective_warn_lines(old)} -> {effective_warn_lines(new)})")
        if effective_fail_lines(new) > effective_fail_lines(old):
            loosened.append(f"effective fail_lines raised ({effective_fail_lines(old)} -> {effective_fail_lines(new)})")

        old_fams, new_fams = old.baseline_families, new.baseline_families
        old_by_members = {frozenset(f.members): f for f in old_fams}
        matched_old_ids: set[str] = set()
        for nf in new_fams:
            nf_set = frozenset(nf.members)
            exact = old_by_members.get(nf_set)
            if exact is not None and exact.id not in matched_old_ids:
                matched_old_ids.add(exact.id)
                if nf.tokens > exact.tokens:
                    loosened.append(f"clone_family `{nf.id}` tokens raised ({exact.tokens} -> {nf.tokens})")
                elif nf.tokens < exact.tokens:
                    tightened.append(f"clone_family `{nf.id}` tokens lowered ({exact.tokens} -> {nf.tokens})")
            else:
                loosened.append(f"clone_family `{nf.id}` added, duplicated, or changed members")
        for of in old_fams:
            if of.id not in matched_old_ids:
                tightened.append(f"clone_family `{of.id}` retired")

        old_cyc = old.baseline_doc.get("cycles") or {}
        new_cyc = new.baseline_doc.get("cycles") or {}
        for pkg, oentry in sorted(old_cyc.items()):
            if pkg not in new_cyc:
                if existing_pkgs is None or pkg in existing_pkgs:
                    loosened.append(f"cycles.{pkg} dropped from baseline")
                continue
            nentry = new_cyc[pkg]
            if int(nentry["in_cycle"]) > int(oentry["in_cycle"]):
                loosened.append(f"cycles.{pkg}.in_cycle raised ({oentry['in_cycle']} -> {nentry['in_cycle']})")
            elif int(nentry["in_cycle"]) < int(oentry["in_cycle"]):
                tightened.append(f"cycles.{pkg}.in_cycle lowered ({oentry['in_cycle']} -> {nentry['in_cycle']})")
            o_ac, n_ac = set(oentry.get("acyclic", ())), set(nentry.get("acyclic", ()))
            dropped_ac = o_ac - n_ac
            if existing_mods is not None and pkg in existing_mods:
                dropped_ac = dropped_ac & existing_mods[pkg]
            for mod in sorted(dropped_ac):
                loosened.append(f"cycles.{pkg} dropped protected acyclic module `{mod}`")
            for mod in sorted(n_ac - o_ac):
                tightened.append(f"cycles.{pkg} protected acyclic module `{mod}`")
            o_cyc = set(oentry["cyclic"]) if "cyclic" in oentry else None
            n_cyc = set(nentry["cyclic"]) if "cyclic" in nentry else None
            if o_cyc is not None:
                if n_cyc is None and int(nentry["in_cycle"]) > 0:
                    loosened.append(f"cycles.{pkg} dropped cyclic allowlist while in_cycle={nentry['in_cycle']}")
                elif n_cyc is not None:
                    for mod in sorted(n_cyc - o_cyc):
                        loosened.append(f"cycles.{pkg} added cyclic module `{mod}`")
                    for mod in sorted(o_cyc - n_cyc):
                        tightened.append(f"cycles.{pkg} retired cyclic module `{mod}`")
        for pkg, nentry in sorted(new_cyc.items()):
            if pkg not in old_cyc:
                if int(nentry["in_cycle"]) > 0:
                    loosened.append(f"cycles.{pkg} added with in_cycle={nentry['in_cycle']}")
                else:
                    tightened.append(f"cycles.{pkg} added acyclic baseline")

        old_supps = {k: int(v) for k, v in (old.baseline_doc.get("suppressions") or {}).items()}
        new_supps = {k: int(v) for k, v in (new.baseline_doc.get("suppressions") or {}).items()}
        for pkg in sorted(set(old_supps) | set(new_supps)):
            ocap, ncap = old_supps.get(pkg, 0), new_supps.get(pkg, 0)
            if ncap > ocap:
                loosened.append(f"suppressions.{pkg} cap raised ({ocap} -> {ncap})")
            elif ncap < ocap:
                tightened.append(f"suppressions.{pkg} cap lowered ({ocap} -> {ncap})")

    old_var_counts = Counter(_variant_row_key(v) for v in old.variants)
    new_var_counts = Counter(_variant_row_key(v) for v in new.variants)
    for key, cnt in sorted(new_var_counts.items()):
        if cnt > old_var_counts[key]:
            loosened.append("variants.toml added, duplicated, or modified variant")
    for key, cnt in sorted(old_var_counts.items()):
        if cnt > new_var_counts[key]:
            tightened.append("variants.toml retired variant")

    old_waivers_by_id = {str(w.get("id", "")).strip(): w for w in old.waivers_raw if str(w.get("id", "")).strip()}
    seen_new_ids: set[str] = set()
    for nw in new.waivers_raw:
        wid = str(nw.get("id", "")).strip()
        if not wid or wid in seen_new_ids:
            loosened.append(f"waivers.toml added or duplicated waiver `{wid or '?'}`")
            continue
        seen_new_ids.add(wid)
        if wid not in old_waivers_by_id:
            loosened.append(f"waivers.toml added waiver `{wid}`")
            continue
        ow = old_waivers_by_id[wid]
        if str(nw.get("rule", "")).strip() != str(ow.get("rule", "")).strip():
            loosened.append(f"waivers.toml mutated rule on `{wid}`")
        if str(nw.get("symbol", "*")).strip() != str(ow.get("symbol", "*")).strip():
            loosened.append(f"waivers.toml mutated symbol on `{wid}`")
        try:
            o_exp = datetime.date.fromisoformat(str(ow.get("expires", "")).strip())
            n_exp = datetime.date.fromisoformat(str(nw.get("expires", "")).strip())
            if n_exp > o_exp:
                loosened.append(f"waivers.toml extended expires on `{wid}` ({o_exp.isoformat()} -> {n_exp.isoformat()})")
            elif n_exp < o_exp:
                tightened.append(f"waivers.toml shortened expires on `{wid}` ({o_exp.isoformat()} -> {n_exp.isoformat()})")
        except ValueError:
            loosened.append(f"waivers.toml mutated expires on `{wid}`")
    for wid in sorted(set(old_waivers_by_id) - seen_new_ids):
        tightened.append(f"waivers.toml deleted waiver `{wid}`")

    return PolicyDiff(loosened=tuple(loosened), tightened=tuple(tightened), changed_files=changed_policy_files)


def verify_bootstrap_consistency(
    pP: PolicyBundle,
    cur_fams: list[CloneFamily],
    cur_cycles: dict[str, CycleSummary],
    cur_supps: dict[str, int],
) -> list[Finding]:
    """Verifies onboarding bootstrap `.goodfence/` equals a fresh `init` and hides no live violations."""
    findings: list[Finding] = []
    if not pP.has_baseline or pP.baseline_doc is None:
        return [
            Finding(
                "HARD FAIL", "goodfence-bootstrap-inconsistent", BASELINE_REL, 1, BASELINE_REL,
                "fresh baseline matching init", "missing or invalid baseline",
                "bootstrap PR must include a clean baseline generated by `goodfence init`",
                anchor=f"bootstrap\x00{BASELINE_REL}",
            )
        ]
    if pP.variants:
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-bootstrap-inconsistent", VARIANTS_REL, 1, VARIANTS_REL,
                "0 variants during bootstrap", f"{len(pP.variants)} variant(s)",
                "initial bootstrap cannot include pre-signed variants",
                anchor=f"bootstrap\x00{VARIANTS_REL}",
            )
        )
    if pP.waivers_raw:
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-bootstrap-inconsistent", WAIVERS_REL, 1, WAIVERS_REL,
                "0 waivers during bootstrap", f"{len(pP.waivers_raw)} waiver(s)",
                "initial bootstrap cannot include waivers hiding live violations",
                anchor=f"bootstrap\x00{WAIVERS_REL}",
            )
        )
    if _baseline_warn_limit(pP) != pP.config.warn_lines or _baseline_fail_limit(pP) != pP.config.fail_lines:
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-bootstrap-inconsistent", BASELINE_REL, 1, "limits",
                f"warn={pP.config.warn_lines}, fail={pP.config.fail_lines}",
                f"warn={_baseline_warn_limit(pP)}, fail={_baseline_fail_limit(pP)}",
                "bootstrap baseline [limits] must match config.toml [size]",
                anchor="bootstrap\x00limits",
            )
        )
    if [(f.id, f.tokens, f.members) for f in pP.baseline_families] != [(f.id, f.tokens, f.members) for f in cur_fams]:
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-bootstrap-inconsistent", BASELINE_REL, 1, "clone_family",
                f"{len(cur_fams)} families matching fresh init",
                f"{len(pP.baseline_families)} families (mismatch)",
                "bootstrap baseline clone_family does not match fresh `goodfence init`",
                anchor="bootstrap\x00clone_family",
            )
        )
    expected_cyc = cycle_summaries_to_dict(cur_cycles)
    actual_cyc: dict[str, dict[str, Any]] = {}
    for pkg, e in sorted((pP.baseline_doc.get("cycles") or {}).items()):
        rec: dict[str, Any] = {"modules": int(e["modules"]), "in_cycle": int(e["in_cycle"]), "acyclic": sorted(e["acyclic"])}
        if e.get("cyclic"):
            rec["cyclic"] = sorted(e["cyclic"])
        actual_cyc[pkg] = rec
    if actual_cyc != expected_cyc:
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-bootstrap-inconsistent", BASELINE_REL, 1, "cycles",
                "cycles matching fresh init", "mismatch",
                "bootstrap baseline [cycles] does not match fresh `goodfence init`",
                anchor="bootstrap\x00cycles",
            )
        )
    actual_supps = {k: int(v) for k, v in sorted((pP.baseline_doc.get("suppressions") or {}).items())}
    expected_supps = {k: int(v) for k, v in sorted(cur_supps.items())}
    if actual_supps != expected_supps:
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-bootstrap-inconsistent", BASELINE_REL, 1, "suppressions",
                str(expected_supps), str(actual_supps),
                "bootstrap baseline [suppressions] does not match fresh `goodfence init`",
                anchor="bootstrap\x00suppressions",
            )
        )
    return findings
