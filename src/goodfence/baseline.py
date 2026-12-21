"""Load, validate, migrate, format, and monotonically tighten `.goodfence/` baseline & variant files."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from goodfence.agent.prepush_refs import load_toml
from goodfence.agent.safeio import safe_write_repo_file
from goodfence.config import DEFAULT_FAIL_LINES, DEFAULT_WARN_LINES, toml_str
from goodfence.layer_config import format_layer_edges, parse_layer_edges
from goodfence.model import DETECTOR_VERSION, LEGACY_DETECTOR, CloneFamily, CycleSummary, LayerKey

SCHEMA_VERSION = 1
SUPPORTED_DETECTOR_VERSIONS: frozenset[str] = frozenset({LEGACY_DETECTOR, DETECTOR_VERSION})

BASELINE_REL = ".goodfence/baseline.toml"
VARIANTS_REL = ".goodfence/variants.toml"
WAIVERS_REL = ".goodfence/waivers.toml"


def _is_non_neg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def parse_baseline_toml(txt: str) -> tuple[dict[str, Any] | None, list[CloneFamily] | None, str | None]:
    """Parses and strictly validates `.goodfence/baseline.toml` (`goodfence/1` or `goodfence/2`)."""
    try:
        doc = load_toml(txt)
    except Exception as exc:
        return None, None, f"malformed {BASELINE_REL}: {exc}"
    if not isinstance(doc, dict):
        return None, None, f"{BASELINE_REL}: root must be a table"
    if unknown := set(doc) - {"schema", "detector", "limits", "clone_family", "cycles", "suppressions", "layer_edge", "tests"}:
        return None, None, f"{BASELINE_REL}: unknown root field {min(unknown)!r}"
    schema = doc.get("schema")
    detector = doc.get("detector")
    if (
        isinstance(schema, bool) or schema != SCHEMA_VERSION
        or not isinstance(detector, str) or detector not in SUPPORTED_DETECTOR_VERSIONS
    ):
        return None, None, f"{BASELINE_REL}: schema/detector mismatch"

    limits = doc.get("limits", {})
    if not isinstance(limits, dict):
        return None, None, f"{BASELINE_REL}: [limits] must be a table"
    if unknown := set(limits) - {"warn_lines", "hard_fail_lines"}:
        return None, None, f"{BASELINE_REL}: unknown limits field {min(unknown)!r}"

    rows = doc.get("clone_family", [])
    if not isinstance(rows, list):
        return None, None, f"{BASELINE_REL}: clone_family must be a list"
    families: list[CloneFamily] = []
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            return None, None, f"{BASELINE_REL}: clone_family[{idx}] must be a table"
        if unknown := set(row) - {"id", "tokens", "members"}:
            return None, None, f"{BASELINE_REL}: unknown clone_family[{idx}] field {min(unknown)!r}"
        fid = row.get("id")
        toks = row.get("tokens")
        members = row.get("members")
        if (
            not isinstance(fid, str)
            or not fid.strip()
            or not isinstance(toks, int)
            or isinstance(toks, bool)
            or toks <= 0
            or not isinstance(members, list)
            or len(members) < 2
            or not all(isinstance(m, str) and m.strip() for m in members)
        ):
            return None, None, f"{BASELINE_REL}: invalid clone_family[{idx}]"
        families.append(CloneFamily(fid, toks, tuple(members)))

    cycles = doc.get("cycles", {})
    if not isinstance(cycles, dict):
        return None, None, f"{BASELINE_REL}: [cycles] must be a table"
    for pkg, entry in cycles.items():
        if not isinstance(entry, dict) or not _is_non_neg_int(entry.get("modules")) or not _is_non_neg_int(entry.get("in_cycle")):
            return None, None, f"{BASELINE_REL}: invalid cycles.{pkg}"
        if unknown := set(entry) - {"modules", "in_cycle", "acyclic", "cyclic"}:
            return None, None, f"{BASELINE_REL}: unknown cycles.{pkg} field {min(unknown)!r}"
        ac = entry.get("acyclic")
        if not isinstance(ac, list) or not all(isinstance(m, str) and m.strip() for m in ac):
            return None, None, f"{BASELINE_REL}: invalid cycles.{pkg}.acyclic"
        if "cyclic" in entry:
            cyc = entry["cyclic"]
            if not isinstance(cyc, list) or not all(isinstance(m, str) and m.strip() for m in cyc):
                return None, None, f"{BASELINE_REL}: invalid cycles.{pkg}.cyclic"

    supps = doc.get("suppressions", {})
    if not isinstance(supps, dict) or not all(_is_non_neg_int(v) for v in supps.values()):
        return None, None, f"{BASELINE_REL}: [suppressions] values must be non-negative integers"

    if "layer_edge" in doc:
        try:
            parse_layer_edges(doc["layer_edge"])
        except ValueError as exc:
            return None, None, str(exc)

    tests_tbl = doc.get("tests")
    if tests_tbl is not None:
        if not isinstance(tests_tbl, dict):
            return None, None, f"{BASELINE_REL}: [tests] must be a table"
        for pkg, entry in tests_tbl.items():
            if not isinstance(entry, dict):
                return None, None, f"{BASELINE_REL}: invalid tests.{pkg}"
            if unknown := set(entry) - {"active_tests", "assert_calls"}:
                return None, None, f"{BASELINE_REL}: unknown tests.{pkg} field {min(unknown)!r}"
            if not _is_non_neg_int(entry.get("active_tests")) or not _is_non_neg_int(entry.get("assert_calls")):
                return None, None, f"{BASELINE_REL}: invalid tests.{pkg}"

    return doc, families, None


def migrate_baseline_text(
    txt: str, *, warn_lines: int, hard_fail_lines: int, remeasured: tuple[str, list[CloneFamily]] | None = None,
) -> tuple[str | None, bool, str | None]:
    """Validates and canonicalizes a baseline (rejects unknown detector tags).

    The detector tag and the clone rows change only together: `remeasured` is `(tag, families measured in it)`.
    """
    doc, families, err = parse_baseline_toml(txt)
    if err or doc is None or families is None:
        return None, False, err or f"invalid {BASELINE_REL}"
    limits = doc.get("limits") or {}
    warn_lines = int(limits.get("warn_lines", warn_lines))
    hard_fail_lines = int(limits.get("hard_fail_lines", hard_fail_lines))
    cycles: dict[str, dict[str, Any]] = {}
    for pkg, entry in sorted((doc.get("cycles") or {}).items()):
        ent: dict[str, Any] = {
            "modules": int(entry["modules"]),
            "in_cycle": int(entry["in_cycle"]),
            "acyclic": list(entry["acyclic"]),
        }
        if "cyclic" in entry:
            ent["cyclic"] = list(entry["cyclic"])
        cycles[pkg] = ent
    supps = {pkg: int(v) for pkg, v in sorted((doc.get("suppressions") or {}).items())}
    tests_map = {
        pkg: {"active_tests": int(e["active_tests"]), "assert_calls": int(e["assert_calls"])}
        for pkg, e in sorted((doc.get("tests") or {}).items())
    }
    detector, families = remeasured or (doc["detector"], families)
    out = format_baseline_toml(
        families, cycles, supps, warn_lines=warn_lines, hard_fail_lines=hard_fail_lines, detector=detector,
        layer_edges=parse_layer_edges(doc["layer_edge"]) if "layer_edge" in doc else (),
        tests=tests_map,
    )
    if doc.get("layer_edge") and "\r\n" in txt and "\n" not in txt.replace("\r\n", ""):
        out = out.replace("\n", "\r\n")
    return out, out != txt, None


def variants_detector(txt: str | None) -> Any:
    """The unit `variants.toml` commits to: its `detector` tag, else `goodfence/1` once it has a row, else none."""
    try:
        doc = load_toml(txt or "")
    except Exception:
        return None
    return doc.get("detector", LEGACY_DETECTOR if doc.get("variant") else None)


def detector_of(baseline_doc: dict[str, Any] | None, variants_text: str | None = None) -> str:
    """The unit of every clone token number in a policy: its baseline's tag (else what `variants.toml` commits to)."""
    unit = baseline_doc["detector"] if baseline_doc else variants_detector(variants_text)
    return unit if isinstance(unit, str) and unit in SUPPORTED_DETECTOR_VERSIONS else DETECTOR_VERSION


def parse_variants_toml(txt: str, *, detector: str | None = None) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Parses and validates `.goodfence/variants.toml`; `detector` is the tag of the baseline it must agree with."""
    try:
        doc = load_toml(txt)
    except Exception as exc:
        return None, f"malformed {VARIANTS_REL}: {exc}"
    schema = doc.get("schema")
    if isinstance(schema, bool) or schema != SCHEMA_VERSION:
        return None, f"{VARIANTS_REL}: schema mismatch"
    unit = variants_detector(txt)
    if unit is not None and (not isinstance(unit, str) or unit not in SUPPORTED_DETECTOR_VERSIONS or detector not in (None, unit)):
        return None, f"{VARIANTS_REL}: tokens are `{unit}` (no `detector` tag means `{LEGACY_DETECTOR}`), which is unsupported or not the detector of {BASELINE_REL}"
    rows = doc.get("variant", [])
    if not isinstance(rows, list):
        return None, f"{VARIANTS_REL}: variant must be a list"
    allowed = {"tokens", "members", "reason", "parity", "signed"}
    for idx, row in enumerate(rows):
        if not isinstance(row, dict) or not set(row.keys()) <= allowed:
            return None, f"{VARIANTS_REL}: invalid variant[{idx}]"
        toks = row.get("tokens")
        members = row.get("members")
        if (
            not isinstance(toks, int)
            or isinstance(toks, bool)
            or toks <= 0
            or not isinstance(members, list)
            or len(members) < 2
            or not all(isinstance(m, str) and m.strip() for m in members)
            or not all(isinstance(row.get(k), str) and row[k].strip() for k in ("reason", "parity"))
            or ("signed" in row and not isinstance(row["signed"], str))
        ):
            return None, f"{VARIANTS_REL}: invalid variant[{idx}]"
    return rows, None


def format_baseline_toml(
    families: list[CloneFamily],
    cycles: dict[str, dict[str, Any]],
    suppressions: dict[str, int],
    *,
    warn_lines: int = DEFAULT_WARN_LINES,
    hard_fail_lines: int = DEFAULT_FAIL_LINES,
    detector: str = DETECTOR_VERSION,
    layer_edges: Iterable[LayerKey] = (),
    tests: dict[str, dict[str, int]] | None = None,
) -> str:
    """Formats deterministic `.goodfence/baseline.toml`; `detector` is the unit `families` were measured in."""
    lines = [
        f"schema = {SCHEMA_VERSION}",
        f"detector = {toml_str(detector)}",
        "",
        "[limits]",
        f"warn_lines = {warn_lines}",
        f"hard_fail_lines = {hard_fail_lines}",
        "",
    ]
    for fam in families:
        members_s = ", ".join(toml_str(m) for m in fam.members)
        lines.extend(
            [
                "[[clone_family]]",
                f"id = {toml_str(fam.id)}",
                f"tokens = {fam.tokens}",
                f"members = [{members_s}]",
                "",
            ]
        )
    for pkg in sorted(cycles):
        entry = cycles[pkg]
        ac_s = ", ".join(toml_str(m) for m in entry["acyclic"])
        lines.extend(
            [
                f"[cycles.{toml_str(pkg)}]",
                f"modules = {entry['modules']}",
                f"in_cycle = {entry['in_cycle']}",
                f"acyclic = [{ac_s}]",
            ]
        )
        if "cyclic" in entry:
            cyc_s = ", ".join(toml_str(m) for m in entry["cyclic"])
            lines.append(f"cyclic = [{cyc_s}]")
        lines.append("")
    lines.append("[suppressions]")
    for pkg in sorted(suppressions):
        lines.append(f"{toml_str(pkg)} = {suppressions[pkg]}")
    lines.append("")
    if tests:
        for pkg in sorted(tests):
            entry = tests[pkg]
            lines.extend([
                f"[tests.{toml_str(pkg)}]",
                f"active_tests = {int(entry['active_tests'])}",
                f"assert_calls = {int(entry['assert_calls'])}",
                "",
            ])
    layer_rows = format_layer_edges(layer_edges)
    return "\n".join(lines).rstrip() + "\n" + ("\n" + layer_rows if layer_rows else "")


def format_variants_toml(rows: Sequence[dict[str, Any]], detector: str) -> str:
    """Formats `.goodfence/variants.toml` from parsed rows (the empty template when there are none)."""
    out = [format_empty_variants_toml(detector) if not rows else f"schema = {SCHEMA_VERSION}\ndetector = {toml_str(detector)}\n"]
    for row in rows:
        out += ["\n[[variant]]\n", f"tokens = {row['tokens']}\n", f"members = [{', '.join(toml_str(m) for m in row['members'])}]\n"]
        out += [f"{key} = {toml_str(row[key])}\n" for key in ("reason", "parity", "signed") if key in row]
    return "".join(out)


def format_empty_variants_toml(detector: str = DETECTOR_VERSION) -> str:
    return (
        f"schema = {SCHEMA_VERSION}\ndetector = {toml_str(detector)}\n\n"
        "# Signed intentional clone variants (must match protected target policy).\n"
        "# [[variant]]\n"
        '# tokens = 250\n'
        '# members = ["src/a.py::fn_a", "src/b.py::fn_b"]\n'
        '# reason = "intentional platform split"\n'
        '# parity = "tests/test_parity.py"\n'
        '# signed = "owner 2026-01-01"\n'
    )


def format_empty_waivers_toml() -> str:
    return (
        f"schema = {SCHEMA_VERSION}\n\n"
        "# Time-boxed waivers (hard-fail once expired; variant authority rules are non-waivable).\n"
        "# [[waiver]]\n"
        '# id = "W-001"\n'
        '# rule = "goodfence-suppression-grown"\n'
        '# symbol = "*"\n'
        '# reason = "migration cleanup"\n'
        '# expires = "2026-12-31"\n'
    )


def cycle_summaries_to_dict(summaries: dict[str, CycleSummary]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for pkg, s in sorted(summaries.items()):
        ent: dict[str, Any] = {
            "modules": s.modules,
            "in_cycle": s.in_cycle,
            "acyclic": list(s.acyclic),
        }
        if s.cyclic:
            ent["cyclic"] = list(s.cyclic)
        out[pkg] = ent
    return out


_LANG_PKG_PREFIXES: dict[str, tuple[str, ...]] = {
    "rust": ("rust:",),
    "python": ("python:",),
    "cpp": ("cpp:",),
    "csharp": ("csharp:",),
    "jsts": ("jsts:",),
    "mobile": ("swift:", "kotlin:"),
}


def tighten_baseline(
    old_doc: dict[str, Any],
    old_fams: list[CloneFamily],
    cur_fams: list[CloneFamily],
    shrinks: dict[str, list[CloneFamily]],
    cur_cycles: dict[str, CycleSummary],
    cur_supps: dict[str, int],
    *,
    scanned_langs: Sequence[str],
) -> tuple[list[CloneFamily], dict[str, dict[str, Any]], dict[str, int]]:
    """Monotonically tightens clones, cycles, and suppressions — NEVER loosens any bound."""
    new_fams: list[CloneFamily] = []
    seen_ids: set[str] = set()
    for br in old_fams:
        if br.id in shrinks:
            repls = shrinks[br.id]
            if sum(h.tokens for h in repls) < br.tokens:
                for rep in repls:
                    if rep.id not in seen_ids:
                        seen_ids.add(rep.id)
                        new_fams.append(rep)
                continue
        if br.id not in seen_ids:
            seen_ids.add(br.id)
            new_fams.append(br)
    new_fams.sort(key=lambda f: (-f.tokens, f.id, f.members))

    scanned_prefixes = tuple(
        pref for lang in scanned_langs for pref in _LANG_PKG_PREFIXES.get(lang, (f"{lang}:",))
    )

    def _is_stale_in_scan(pkg: str) -> bool:
        return pkg.startswith(scanned_prefixes)

    old_cyc: dict[str, Any] = old_doc.get("cycles") or {}
    cyc_out: dict[str, dict[str, Any]] = {}
    for pkg in sorted(set(old_cyc) | set(cur_cycles)):
        if pkg not in cur_cycles:
            if _is_stale_in_scan(pkg):
                continue
            prev = old_cyc[pkg]
            ent: dict[str, Any] = {
                "modules": prev["modules"],
                "in_cycle": prev["in_cycle"],
                "acyclic": sorted(prev["acyclic"]),
            }
            if "cyclic" in prev:
                ent["cyclic"] = sorted(prev["cyclic"])
            cyc_out[pkg] = ent
            continue
        cur = cur_cycles[pkg]
        cur_ac = set(cur.acyclic)
        cur_all = cur_ac | set(cur.cyclic)
        if pkg in old_cyc:
            prev = old_cyc[pkg]
            kept = set(prev["acyclic"]) & cur_all
            new_in_cycle = min(prev["in_cycle"], cur.in_cycle)
            ent = {
                "modules": cur.modules,
                "in_cycle": new_in_cycle,
                "acyclic": sorted(kept | cur_ac),
            }
            if "cyclic" in prev and new_in_cycle > 0:
                kept_cyc = sorted(set(prev["cyclic"]) & set(cur.cyclic))
                ent["in_cycle"] = min(new_in_cycle, len(kept_cyc))
                if kept_cyc:
                    ent["cyclic"] = kept_cyc
            cyc_out[pkg] = ent
        else:
            ent = {
                "modules": cur.modules,
                "in_cycle": cur.in_cycle,
                "acyclic": sorted(cur_ac),
            }
            if cur.cyclic:
                ent["cyclic"] = sorted(cur.cyclic)
            cyc_out[pkg] = ent

    old_supps: dict[str, Any] = old_doc.get("suppressions") or {}
    supps_out: dict[str, int] = {}
    for pkg in sorted(set(old_supps) | set(cur_supps)):
        if pkg not in cur_supps:
            if _is_stale_in_scan(pkg):
                continue
            supps_out[pkg] = int(old_supps[pkg])
        elif pkg in old_supps:
            supps_out[pkg] = min(int(old_supps[pkg]), cur_supps[pkg])
        else:
            supps_out[pkg] = cur_supps[pkg]

    return new_fams, cyc_out, supps_out


def tighten_test_floors(
    old_tests: dict[str, Any], cur_tests: dict[str, tuple[int, int]],
) -> dict[str, dict[str, int]]:
    """Monotonically raises `[tests.<pkg>]` floors — NEVER lowers any floor."""
    out: dict[str, dict[str, int]] = {}
    for pkg in sorted(set(old_tests) | set(cur_tests)):
        prev = old_tests.get(pkg)
        cur = cur_tests.get(pkg)
        if prev is not None and cur is not None:
            out[pkg] = {
                "active_tests": max(int(prev["active_tests"]), cur[0]),
                "assert_calls": max(int(prev["assert_calls"]), cur[1]),
            }
        elif prev is not None:
            out[pkg] = {"active_tests": int(prev["active_tests"]), "assert_calls": int(prev["assert_calls"])}
        elif cur is not None and (cur[0] > 0 or cur[1] > 0):
            out[pkg] = {"active_tests": cur[0], "assert_calls": cur[1]}
    return out


def write_init_files(
    repo: Path,
    families: list[CloneFamily],
    cycles: dict[str, CycleSummary],
    suppressions: dict[str, int],
    *,
    force: bool = False,
    warn_lines: int = DEFAULT_WARN_LINES,
    hard_fail_lines: int = DEFAULT_FAIL_LINES,
    detector: str = DETECTOR_VERSION,
    layer_edges: Iterable[LayerKey] = (),
    tests: dict[str, dict[str, int]] | None = None,
) -> None:
    """Writes `.goodfence/baseline.toml`, `.goodfence/variants.toml`, and `.goodfence/waivers.toml` via symlink-safe I/O."""
    safe_write_repo_file(
        repo,
        BASELINE_REL,
        format_baseline_toml(
            families,
            cycle_summaries_to_dict(cycles),
            suppressions,
            warn_lines=warn_lines,
            hard_fail_lines=hard_fail_lines,
            detector=detector,
            layer_edges=layer_edges,
            tests=tests,
        ),
        mode=0o644,
        exclusive=not force,
    )
    for rel, content in ((VARIANTS_REL, format_empty_variants_toml(detector)), (WAIVERS_REL, format_empty_waivers_toml())):
        if not (repo / rel).exists() and not (repo / rel).is_symlink():
            try:
                safe_write_repo_file(repo, rel, content, mode=0o644, exclusive=True)
            except FileExistsError:
                pass
