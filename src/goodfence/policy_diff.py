"""Policy bundle loading, case-alias checks, policy diff, and bootstrap verification."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, replace
import datetime
import hashlib
import json
import os
import posixpath
import re
import stat
import tomllib
from pathlib import Path
from typing import Any

from goodfence.agent.safeio import open_dir_nofollow, validate_git_admin_paths
from goodfence.baseline import (
    BASELINE_REL,
    VARIANTS_REL,
    WAIVERS_REL,
    cycle_summaries_to_dict,
    detector_of,
    parse_baseline_toml,
    parse_variants_toml,
)
from goodfence.clones import _variant_row_key, detect_clones, evaluate_detector_migration
from goodfence.config import CONFIG_REL, GATE_ALIASES, GATE_KEYS, GoodfenceConfig, parse_config
from goodfence.git_io import list_tree_entries, read_blobs_batch, resolve_commit, resolve_git_toplevel, run_git, run_git_bytes
from goodfence.langs import resolve_langs
from goodfence.layer_config import LAYER_ALL_RULE_IDS, LAYER_RULE_STALE, parse_layer_edges, selectors_subset, validate_layer_bundle
from goodfence.model import DETECTOR_VERSION, CloneFamily, CycleSummary, Finding, FuncInfo, LayerKey, ScanSnapshot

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
    layer_edges: frozenset[LayerKey] = frozenset()

    @property
    def detector(self) -> str:
        """The unit of every clone token number in this policy; live families are measured in it before any comparison."""
        return detector_of(self.baseline_doc, self.variants_text)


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
        pvars, verr = parse_variants_toml(var_txt, detector=bl_doc["detector"] if bl_doc else None)
        if verr or pvars is None:
            errors.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", VARIANTS_REL, 1, VARIANTS_REL, "valid TOML", verr or "invalid", anchor=f"{VARIANTS_REL}\x00parse")
            )
        else:
            variants = pvars

    waivers_raw, wav_indices, wav_errs = _parse_waivers_raw(wav_txt)
    errors.extend(wav_errs)
    rows = (bl_doc or {}).get("layer_edge")
    layer_edges = parse_layer_edges(rows) if rows else frozenset()
    if layer_edges or any(is_layer_waiver(row) for row in waivers_raw):
        for error in validate_layer_bundle(cfg.layer_rules, layer_edges, waivers_raw):
            rel = error.split(":", 1)[0]
            errors.append(Finding(
                "HARD FAIL", "goodfence-baseline-invalid", rel, 1, rel,
                "valid layer policy", error, anchor=error,
            ))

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
        layer_edges=layer_edges,
    )


def is_layer_waiver(row: dict[str, Any]) -> bool:
    return str(row.get("rule", "")).strip() in LAYER_ALL_RULE_IDS


# Consume strings and comments before matching a header, including inside multiline values.
_BASELINE_TOKENS = re.compile(
    r"""(?P<header>^[ \t]*\[\[[ \t]*(?:layer_edge|"(?:\\.|[^"\n\\])*"|'[^'\n]*')[ \t]*\]\])"""
    r'|"""(?:\\[\s\S]|"{1,2}(?!")|[^"\\])*"{3,5}'
    r"|'''(?:'{1,2}(?!')|[^'])*'{3,5}"
    r'|"(?:\\.|[^"\\])*"|\x27[^\x27]*\x27|#[^\n]*|\n',
    re.MULTILINE,
)


def layer_baseline_lines(bundle: PolicyBundle) -> dict[LayerKey, int]:
    """Locate layer array-of-table headers in source order."""
    if not bundle.layer_edges or bundle.baseline_text is None or bundle.baseline_doc is None:
        return {}
    line, lines = 1, []
    for token in _BASELINE_TOKENS.finditer(bundle.baseline_text):
        line += token[0].count("\n")
        if token.lastgroup == "header" and "layer_edge" in tomllib.loads(token[0]):
            lines.append(line)
    return {
        next(iter(parse_layer_edges([row]))): number
        for row, number in zip(bundle.baseline_doc["layer_edge"], lines)
    }


def resolve_policy_langs(cfg: GoodfenceConfig, cli_langs: str | None) -> list[str]:
    requested = (
        cli_langs if cli_langs and cli_langs != "auto"
        else cfg.languages if isinstance(cfg.languages, str) else list(cfg.languages)
    )
    if not cfg.layer_rules:
        return resolve_langs(requested)
    selected = set(GATE_KEYS)
    if requested not in ("auto", ["auto"]):
        values = requested.split(",") if isinstance(requested, str) else requested
        selected = {
            gate for value in values if (name := value.strip().lower())
            for gate in GATE_ALIASES.get(name, (name,))
        } or selected
    langs = resolve_langs(requested)
    if omitted := [
        f"{rule.id}: {', '.join(gaps)}" for rule in cfg.layer_rules
        if (gaps := sorted(set(rule.langs) - selected))
    ]:
        raise ValueError("--langs omits required layer language coverage (" + ", ".join(omitted) + ")")
    return langs


def policy_scan_matches(old: GoodfenceConfig, new: GoodfenceConfig, cli_langs: str | None) -> bool:
    if not (old.layer_rules or new.layer_rules):
        return old == new

    def inputs(cfg: GoodfenceConfig) -> tuple:
        return (
            frozenset(resolve_policy_langs(cfg, cli_langs)), frozenset(cfg.exclude_dirs),
            frozenset(cfg.generated_globs + cfg.vendor_globs),
            tuple(replace(rule, reason="", waivable=False) for rule in cfg.layer_rules),
        )

    return inputs(old) == inputs(new)


def policy_layer_findings(
    snap: ScanSnapshot, bundle: PolicyBundle, include_state: bool,
    rekeys: Mapping[LayerKey, LayerKey] | None = None,
) -> list[Finding]:
    if snap.layers is None:
        return []
    from goodfence.layers import evaluate_layers

    measurement = snap.layers
    if measurement.active_rules != bundle.config.layer_rules:
        measurement = replace(measurement, active_rules=bundle.config.layer_rules)
    lines = (
        layer_baseline_lines(bundle)
        if include_state and measurement.status == "complete" and bundle.layer_edges - measurement.edges else None
    )
    findings = evaluate_layers(
        measurement, bundle.layer_edges, include_policy_state=include_state,
        baseline_line_map=lines,
    )
    if rekeys:
        symbols = {old.canonical_json(): new.canonical_json() for old, new in rekeys.items()}
        findings = [
            replace(f, detail=f"{f.detail} Renamed key: {symbols[f.symbol]}.")
            if f.rule == LAYER_RULE_STALE and f.symbol in symbols else f
            for f in findings
        ]
    return findings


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
        bundle = replace(bundle, present=True, errors=tuple(extra_errors) + bundle.errors)
    return bundle, None


def _team_policy_at(repo: Path, ref: str) -> PolicyBundle | None:
    commit, _ = resolve_commit(repo, ref)
    if commit:
        policy, _ = load_policy_from_tree(repo, commit)
        if policy and policy.present and not policy.errors and policy.config.mode == "team":
            return policy
    return None


def _attached_team_target(repo: Path) -> str | None:
    toplevel = resolve_git_toplevel(repo)
    if toplevel is None:
        return None
    try:
        admin = validate_git_admin_paths(toplevel)
        directory = os.open(admin.worktree_git_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            def open_marker(name: str, flags: int) -> int:
                return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)

            with open("goodfence-attached.json", encoding="utf-8", opener=open_marker) as marker:
                if not stat.S_ISREG(os.fstat(marker.fileno()).st_mode):
                    return None
                data = json.load(marker)
        finally:
            os.close(directory)
        target = data.get("target") if isinstance(data, dict) else None
        if isinstance(target, str) and target.strip() and _team_policy_at(repo, target.strip()):
            return target.strip()
    except (OSError, ValueError, RecursionError):
        # Unusable attachment metadata leaves the remote and HEAD fallbacks available.
        pass
    return None


def _origin_target(repo: Path) -> str | None:
    rc, ref, _ = run_git(repo, ["symbolic-ref", "refs/remotes/origin/HEAD"])
    ref = ref.strip()
    if rc == 0 and ref.startswith("refs/remotes/origin/") and resolve_commit(repo, ref)[0]:
        return ref
    fallback = "refs/remotes/origin/main"
    return fallback if resolve_commit(repo, fallback)[0] else None


def _anchored_non_ci_target(repo: Path) -> str | None:
    attached = _attached_team_target(repo)
    if attached:
        return attached
    remote = _origin_target(repo)
    if remote:
        origin_policy = _team_policy_at(repo, remote)
        if origin_policy:
            target = origin_policy.config.target
            if target:
                rc, ref, _ = run_git(repo, ["rev-parse", "--symbolic-full-name", "--verify", "--end-of-options", target])
                ref = ref.strip()
                if rc == 0 and ref.startswith("refs/remotes/"):
                    commit, _ = resolve_commit(repo, ref)
                    if commit and commit != resolve_commit(repo, "HEAD")[0]:
                        return ref
            return remote
    head_policy = _team_policy_at(repo, "HEAD")
    if head_policy and head_policy.config.target and resolve_commit(repo, head_policy.config.target)[0]:
        return head_policy.config.target
    return None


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


def _diff_layer_rules(
    old: GoodfenceConfig, new: GoodfenceConfig, loosened: list[str], tightened: list[str],
) -> None:
    before, after = ({rule.id: rule for rule in cfg.layer_rules} for cfg in (old, new))
    for rid in sorted(before.keys() | after.keys()):
        label = f"layers.forbid `{rid}`"
        if rid not in before:
            tightened.append(f"{label} added")
            continue
        if rid not in after:
            loosened.append(f"{label} removed")
            continue
        b, a = before[rid], after[rid]
        for field, old_values, new_values, subset, reverse in (
            ("langs", b.langs, a.langs, None, False),
            ("from", b.from_globs, a.from_globs, selectors_subset, False),
            ("except_from", b.except_from, a.except_from, selectors_subset, True),
            ("to", b.to_globs, a.to_globs, selectors_subset, False),
            ("to_external", b.to_external, a.to_external, None, False),
        ):
            if old_values == new_values:
                continue
            if field in ("to", "to_external") and bool(b.to_globs) != bool(a.to_globs):
                if field == "to":
                    loosened.append(f"{label} destination kind changed (to vs to_external)")
                continue
            old_in_new = subset(old_values, new_values) if subset else set(old_values) <= set(new_values)
            new_in_old = subset(new_values, old_values) if subset else set(new_values) <= set(old_values)
            field_label = f"{label}.{field}"
            if old_in_new and not new_in_old:
                (loosened if reverse else tightened).append(f"{field_label} widened")
            elif new_in_old and not old_in_new:
                (tightened if reverse else loosened).append(f"{field_label} narrowed")
            elif not old_in_new and not new_in_old:
                loosened.append(f"{field_label} changed (inclusion unproved)" if subset else f"{field_label} narrowed")
                added_side, prior_side = (old_values, new_values) if reverse else (new_values, old_values)
                if not subset or any(
                    "*" not in value and "?" not in value and not subset((value,), prior_side)
                    for value in added_side
                ):
                    tightened.append(f"{field_label} {'narrowed' if reverse else 'widened'}")
        if b.dev != a.dev:
            (tightened if a.dev else loosened).append(f"{label}.dev changed to {str(a.dev).lower()}")
        if b.waivable != a.waivable:
            (loosened if a.waivable else tightened).append(f"{label}.waivable changed to {str(a.waivable).lower()}")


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
    # Token numbers under different detector tags are in different units and are never compared: on a tag change
    # every clone row transition is reported for owner review, and `evaluate_detector_migration` checks exactness.
    old_tag, new_tag = old.detector, new.detector
    retag = old.baseline_doc is not None and new.baseline_doc is not None and old_tag != new_tag
    if retag:
        loosened.append(f"baseline detector changed ({old_tag} -> {new_tag})")
    gone = loosened if retag else tightened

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

    # Either direction moves paths across the isolation partition, so every set change is a boundary change.
    for item in sorted(set(oc.protected_globs) ^ set(nc.protected_globs)):
        loosened.append(f"config.protected_globs {'removed' if item in oc.protected_globs else 'added'} `{item}`")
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

    if oc.layer_rules or nc.layer_rules:
        _diff_layer_rules(oc, nc, loosened, tightened)
    for key in sorted(new.layer_edges - old.layer_edges):
        loosened.append(f"layer_edge {key.canonical_json()} added")
    for key in sorted(old.layer_edges - new.layer_edges):
        tightened.append(f"layer_edge {key.canonical_json()} retired")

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
                if retag and nf.tokens != exact.tokens:
                    loosened.append(f"clone_family `{nf.id}` re-measured ({exact.tokens} {old_tag} tokens -> {nf.tokens} {new_tag} tokens)")
                elif nf.tokens > exact.tokens:
                    loosened.append(f"clone_family `{nf.id}` tokens raised ({exact.tokens} -> {nf.tokens})")
                elif nf.tokens < exact.tokens:
                    tightened.append(f"clone_family `{nf.id}` tokens lowered ({exact.tokens} -> {nf.tokens})")
            elif retag:
                loosened.append(f"clone_family `{nf.id}` appears under {new_tag} ({nf.tokens} tokens, {len(nf.members)} fns)")
            else:
                loosened.append(f"clone_family `{nf.id}` added, duplicated, or changed members")
        for of in old_fams:
            if of.id not in matched_old_ids:
                gone.append(f"clone_family `{of.id}` vanishes under {new_tag} (was {of.tokens} {old_tag} tokens)" if retag else f"clone_family `{of.id}` retired")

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

    old_rows, new_rows = ({_variant_row_key(v): v for v in rows} for rows in (old.variants, new.variants))
    old_var_counts = Counter(_variant_row_key(v) for v in old.variants)
    new_var_counts = Counter(_variant_row_key(v) for v in new.variants)

    def unit(row: dict[str, Any], tag: str) -> str:
        return f" (`{row['members'][0]}` +{len(row['members']) - 1}: {row['tokens']} {tag} tokens)" if retag else ""

    for key, cnt in sorted(new_var_counts.items()):
        if cnt > old_var_counts[key]:
            loosened.append("variants.toml added, duplicated, or modified variant" + unit(new_rows[key], new_tag))
    for key, cnt in sorted(old_var_counts.items()):
        if cnt > new_var_counts[key]:
            gone.append("variants.toml retired variant" + unit(old_rows[key], old_tag))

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


def detector_migration_findings(old: PolicyBundle, new: PolicyBundle, functions: list[FuncInfo], new_fams: list[CloneFamily]) -> list[Finding]:
    """The unwaivable check of a policy-only PR that changes the detector tag: `new` is the exact re-measure of `old`."""
    return evaluate_detector_migration(
        detect_clones(functions, detector=old.detector), new_fams, old.baseline_families, old.variants,
        new.baseline_families, new.variants, old_tag=old.detector, new_tag=new.detector,
    )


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
    fresh = pP.detector == DETECTOR_VERSION
    if not fresh or [(f.id, f.tokens, f.members) for f in pP.baseline_families] != [(f.id, f.tokens, f.members) for f in cur_fams]:
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-bootstrap-inconsistent", BASELINE_REL, 1, "clone_family",
                f"clone families matching fresh init in `{DETECTOR_VERSION}`",
                f"{len(pP.baseline_families)} `{pP.detector}` families (mismatch)",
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
