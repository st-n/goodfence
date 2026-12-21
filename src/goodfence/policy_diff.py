"""Policy bundle loading, case-alias checks, policy diff, and bootstrap verification."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, replace
import datetime
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from goodfence.agent.prepush_refs import audit_bom_gitattributes, load_toml

from goodfence.agent.safeio import open_dir_nofollow, validate_git_admin_paths
from goodfence.baseline import (
    BASELINE_REL,
    VARIANTS_REL,
    WAIVERS_REL,
    cycle_summaries_to_dict,
    detector_of,
    format_baseline_toml,
    parse_baseline_toml,
    parse_variants_toml,
)
from goodfence.clones import _variant_row_key, detect_clones, evaluate_detector_migration
from goodfence.config import AUTO_GATE_KEYS, CONFIG_REL, GATE_ALIASES, GoodfenceConfig, diff_ci, parse_config
from goodfence.git_io import (
    _path_is_excluded, read_blobs_batch, resolve_commit, resolve_git_toplevel, run_git, run_git_bytes,
)
from goodfence.langs.registry import _ext_to_lang, _path_language, resolve_langs
from goodfence.layer_config import (
    LAYER_ALL_RULE_IDS, LAYER_RULE_INTEGRITY, LAYER_RULE_STALE, compact_json,
    parse_layer_edges, validate_layer_bundle,
)
from goodfence.lockfile_config import CargoLockPolicy, diff_cargo_policy
from goodfence.model import (
    DETECTOR_VERSION, CloneFamily, CycleSummary, Finding, FuncInfo, LayerKey, LayerRule, ScanSnapshot, _dedupe_findings,
)
from goodfence.policy_layers import (
    UNITY_RULES, _diff_layer_rules, authority_languages, config_remainder, layer_rules_equivalent, malformed_authority,
    resolver_equal, resolver_changes, scan_rules_match, unlayered_scan_matches, unity_rules,
)
from goodfence.policy_paths import (
    POLICY_BASENAMES as POLICY_BASENAMES,
    POLICY_FILES,
    POLICY_FILE_SET,
    REGULAR_MODES,
    check_tree_policy_aliases as check_tree_policy_aliases,
    check_worktree_policy_aliases as check_worktree_policy_aliases,
)
from goodfence.test_integrity import diff_test_policy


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
    unproven_clone_move: bool = False

    @property
    def detector(self) -> str:
        """Detector units shared by all clone counts in this policy."""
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
        doc = load_toml(waivers_text)
    except Exception as exc:
        return [], (), [Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL,
            1, WAIVERS_REL, "valid TOML", str(exc), anchor=f"{WAIVERS_REL}\x00toml")]
    if not isinstance(doc, dict):
        return [], (), [Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL,
            1, WAIVERS_REL, "TOML table", "non-table root", anchor=f"{WAIVERS_REL}\x00root")]
    entries = doc.get("waiver", [])
    if not isinstance(entries, list):
        return [], (), [
            Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL,
                1, "waiver", "array of tables", type(entries).__name__, anchor=f"{WAIVERS_REL}\x00waiver")
        ]
    rows: list[dict[str, Any]] = []
    indices: list[int] = []
    errors: list[Finding] = []
    for idx, row in enumerate(entries):
        if not isinstance(row, dict):
            errors.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL,
                    1, f"waiver[{idx}]", "table", type(row).__name__, anchor=f"{idx}\x00")
            )
            continue
        rows.append(dict(row))
        indices.append(idx)
    return rows, tuple(indices), errors


def layer_config_error(cause: str, lang: str) -> Finding:
    symbol = compact_json(("", lang, CONFIG_REL, cause))
    label = {"cpp": "C++", "csharp": "C#"}.get(lang, lang)
    return Finding("HARD FAIL", LAYER_RULE_INTEGRITY, CONFIG_REL, 1, symbol,
                   f"valid {label} layer configuration", cause, anchor=symbol)


def cpp_config_error(cause: str) -> Finding:
    return layer_config_error(cause, "cpp")


def _authority_errors(bundle: PolicyBundle, protected: PolicyBundle | None) -> list[Finding]:
    errors = list(bundle.errors)
    config_errors = [e for e in errors if e.file == CONFIG_REL]
    if config_errors and protected and any(e.rule != LAYER_RULE_INTEGRITY for e in config_errors):
        cause = config_errors[0].anchor.partition("\x00")[2]
        reason = {"invalid-utf8": "invalid-utf8", "read": "config-read"}.get(cause, "invalid-config")
        errors.extend(layer_config_error(reason, lang) for lang in sorted(authority_languages(protected.config)))
    return _dedupe_findings(errors)


def _decode_config(raw: bytes, errors: list[Finding]) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(Finding("HARD FAIL", "goodfence-baseline-invalid", CONFIG_REL, 1, CONFIG_REL,
                              "readable UTF-8 policy file", f"{CONFIG_REL}: cannot read policy file: {exc}",
                              anchor=f"{CONFIG_REL}\x00invalid-utf8"))
        langs = malformed_authority(raw.decode("utf-8", "surrogateescape"))
        errors.extend(layer_config_error("invalid-utf8", lang) for lang in sorted(langs))
        return None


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
                Finding("HARD FAIL", "goodfence-baseline-invalid", CONFIG_REL,
                    1, CONFIG_REL, "valid config", cfg_err or "invalid", anchor=f"{CONFIG_REL}\x00parse")
            )
            errors.extend(layer_config_error("invalid-config", lang) for lang in sorted(malformed_authority(cfg_txt)))
        else:
            cfg = parsed_cfg

    bl_doc: dict[str, Any] | None = None
    bl_fams: list[CloneFamily] = []
    if bl_txt is not None:
        pdoc, pfams, berr = parse_baseline_toml(bl_txt)
        if berr or pdoc is None or pfams is None:
            errors.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", BASELINE_REL,
                    1, BASELINE_REL, "valid TOML", berr or "invalid", anchor=f"{BASELINE_REL}\x00parse")
            )
        else:
            bl_doc = pdoc
            bl_fams = pfams

    variants: list[dict[str, Any]] = []
    if var_txt is not None:
        pvars, verr = parse_variants_toml(var_txt, detector=bl_doc["detector"] if bl_doc else None)
        if verr or pvars is None:
            errors.append(
                Finding("HARD FAIL", "goodfence-baseline-invalid", VARIANTS_REL,
                    1, VARIANTS_REL, "valid TOML", verr or "invalid", anchor=f"{VARIANTS_REL}\x00parse")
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
        if token.lastgroup == "header" and "layer_edge" in load_toml(token[0]):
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
    selected = set(AUTO_GATE_KEYS)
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
    if config_remainder(old, new) or resolver_changes(old, new):
        return False
    if not (old.layer_rules or new.layer_rules):
        return unlayered_scan_matches(old, new)

    def inputs(cfg: GoodfenceConfig) -> tuple:
        return (
            frozenset(resolve_policy_langs(cfg, cli_langs)), frozenset(cfg.exclude_dirs),
            frozenset(cfg.generated_globs + cfg.vendor_globs), cfg.cpp, cfg.compression,
            tuple(rule.id for rule in cfg.layer_rules),
        )

    return inputs(old) == inputs(new) and all(
        scan_rules_match(a, b) for a, b in zip(old.layer_rules, new.layer_rules)
    )


def compression_entries(
    entries: list[tuple[str, str, str]], target: GoodfenceConfig,
) -> list[tuple[str, str, str]]:
    """Treat newly eligible paths as additions even if Git found a predecessor."""
    extensions = _ext_to_lang(resolve_policy_langs(target, None))
    excluded = frozenset(target.exclude_dirs)
    globs = target.generated_globs + target.vendor_globs
    return [
        ("A", new, new) if status.startswith(("M", "T", "R")) and (
            not _path_language(old, extensions) or _path_is_excluded(old, excluded, globs)
        ) else (status, old, new)
        for status, old, new in entries
    ]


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


def policy_listing_signature(listing: bytes, width: int) -> tuple:
    """Four canonical policy entries in order, including modes and object identities."""
    found: dict[str, tuple] = {}
    for rec in listing.split(b"\0")[:-1] if listing.endswith(b"\0") else ([b"!"] if listing else []):
        m = re.fullmatch(rb"([0-7]{6}) (blob|tree|commit) ([0-9a-f]{%d})\t(.+)" % width, rec, re.S)
        if m is None or (rel := m[4].decode("utf-8", "replace")) not in POLICY_FILE_SET or rel in found:
            raise ValueError("malformed policy listing framing")
        mode, kind, oid = (g.decode() for g in m.groups()[:3])
        found[rel] = ("blob", oid) if kind == "blob" and mode in REGULAR_MODES else (mode, oid)
    return tuple(found.get(rel) for rel in POLICY_FILES)


def waiver_expiry(row: dict[str, Any]) -> datetime.date | None:
    try:
        return datetime.date.fromisoformat(row["expires"].strip())
    except (KeyError, AttributeError, ValueError):
        return None


def waiver_rows_valid(bundle: PolicyBundle) -> bool:
    """Shape-check raw waiver rows without evaluating expiry: expired rows remain valid history."""
    from goodfence.ratchet import NON_WAIVABLE_RULES
    vals = [[row.get(k, "*" if k == "symbol" else None) for k in ("id", "rule", "reason", "expires", "symbol")]
            for row in bundle.waivers_raw]
    return all(all(isinstance(v, str) and v.strip() for v in row) and row[1].strip() not in NON_WAIVABLE_RULES
               and (waiver_expiry(raw) is not None or row[1].strip() in LAYER_ALL_RULE_IDS)
               for row, raw in zip(vals, bundle.waivers_raw)) and len({row[0].strip() for row in vals}) == len(vals)


def _authority_bundle(blobs, errors) -> PolicyBundle:
    """Check managed authority on load. Import sessions can still inspect and report drift."""
    bundle = _build_policy_bundle(blobs, tuple(errors))
    cfg = bundle.config
    if cfg.engine.csharp.unity and unity_rules(cfg) not in ((), UNITY_RULES):
        error = layer_config_error("incomplete or conflicting managed unity- rules", "csharp")
        return replace(bundle, errors=(*bundle.errors, error))
    return bundle


def load_policy_from_tree(
    repo: Path, tree_or_rev: str, prefetch: tuple[bytes, Mapping[str, str]] | None = None,
) -> tuple[PolicyBundle | None, str | None]:
    """Loads and parses the 4 policy files from git commit or tree `tree_or_rev` in one batched lookup.

    `prefetch` carries a validated `ls-tree -z` listing and strictly decoded texts by blob OID.
    """
    rc, out_b, err_b = (0, prefetch[0], b"") if prefetch else run_git_bytes(
        repo, ["ls-tree", "-z", tree_or_rev, "--", *POLICY_FILES])
    if rc != 0:
        v_rc, _, v_err = run_git(repo, ["rev-parse", "--verify", f"{tree_or_rev}^{{object}}"])
        if v_rc != 0:
            return None, f"invalid revision `{tree_or_rev}`: {v_err.strip()}"
        return None, err_b.decode("utf-8", errors="replace").strip() or f"git ls-tree failed for `{tree_or_rev}`"
    if bom_err := audit_bom_gitattributes(repo, tree_or_rev, run_git_bytes, read_blobs_batch):
        return None, bom_err
    wanted: list[tuple[str, str]] = []; extra_errors: list[Finding] = []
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
    if prefetch:
        raw_blobs = {oid: text.encode("utf-8") for oid, text in prefetch[1].items()}
    elif wanted:
        raw_blobs, blob_err = read_blobs_batch(repo, [oid for _, oid in wanted])
        if blob_err is not None:
            return None, blob_err

    blobs: dict[str, str | None] = {rel: None for rel in POLICY_FILES}
    for rel, oid in wanted:
        if oid not in raw_blobs:
            return None, f"missing git blob `{oid}` for `{rel}`"
        blobs[rel] = (_decode_config(raw_blobs[oid], extra_errors) if rel == CONFIG_REL
                      else raw_blobs[oid].decode("utf-8", errors="replace"))
    return _authority_bundle(blobs, extra_errors), None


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


def _remote_team_target(repo: Path, remote: str | None) -> str | None:
    if not remote or not (policy := _team_policy_at(repo, remote)):
        return None
    if target := policy.config.target:
        rc, ref, _ = run_git(repo, ["rev-parse", "--symbolic-full-name", "--verify", "--end-of-options", target])
        ref = ref.strip()
        if rc == 0 and ref.startswith("refs/remotes/"):
            commit, _ = resolve_commit(repo, ref)
            if commit and commit != resolve_commit(repo, "HEAD")[0]:
                return ref
    return remote


def _anchored_non_ci_target(repo: Path) -> str | None:
    if target := _attached_team_target(repo) or _remote_team_target(repo, _origin_target(repo)):
        return target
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
                blobs[rel] = _decode_config(raw, errors) if rel == CONFIG_REL else raw.decode("utf-8")
        except (UnicodeDecodeError, OSError) as exc:
            errors.append(Finding(
                "HARD FAIL", "goodfence-baseline-invalid", rel, 1, rel,
                "readable UTF-8 policy file", f"{rel}: cannot read policy file: {exc}", anchor=f"{rel}\x00read",
            ))
    return _authority_bundle(blobs, errors)


def _baseline_limits(bundle: PolicyBundle) -> tuple[int, int]:
    limits = (bundle.baseline_doc or {}).get("limits") or {}
    def limit(key, default):
        value = limits.get(key)
        return value if type(value) is int and value > 0 else default
    return limit("warn_lines", bundle.config.warn_lines), limit("hard_fail_lines", bundle.config.fail_lines)


def effective_warn_lines(bundle: PolicyBundle) -> int:
    return min(bundle.config.warn_lines, _baseline_limits(bundle)[0])


def effective_fail_lines(bundle: PolicyBundle) -> int:
    return min(bundle.config.fail_lines, _baseline_limits(bundle)[1])


def _baseline_moved(target, mapped):
    return (target.baseline_families != mapped.baseline_families or target.layer_edges != mapped.layer_edges
            or any(target.baseline_doc.get(k, {}) != mapped.baseline_doc.get(k, {}) for k in ("cycles", "suppressions")))

def canonical_rekey(target: PolicyBundle, mapped: PolicyBundle, measured, caps=None) -> bytes:
    live = {f.members: f.tokens for f in measured}
    rows, ids, changed = [], set(), set()
    for old, row in zip(target.baseline_families, mapped.baseline_families, strict=True):
        if row.id in ids:
            raise ValueError("ambiguous clone family ID")
        ids.add(row.id)
        if old.members != row.members:
            changed.add(row.id)
            cap = (caps or {}).get(row.id, old.tokens)
            if row.members not in live or type(cap) is not int or not live[row.members] <= cap <= old.tokens:
                raise ValueError(f"unproven clone rekey or invalid cap for {row.id}")
            row = replace(row, tokens=cap)
        rows.append(row)
    if mapped.unproven_clone_move or not _baseline_moved(target, mapped) or (caps and caps.keys() - changed):
        raise ValueError("no unique content-preserving clone move for requested rekey")
    return format_baseline_toml(
        sorted(rows, key=lambda f: (-f.tokens, f.id, f.members)), mapped.baseline_doc.get("cycles", {}), mapped.baseline_doc.get("suppressions", {}),
        warn_lines=_baseline_limits(target)[0], hard_fail_lines=_baseline_limits(target)[1],
        detector=target.detector, layer_edges=mapped.layer_edges, tests=mapped.baseline_doc.get("tests")).encode()


def diff_policies(
    old: PolicyBundle,
    new: PolicyBundle,
    *,
    existing_pkgs: set[str] | None = None,
    existing_mods: dict[str, set[str]] | None = None,
    changed_policy_files: tuple[str, ...] = (),
    cargo_before: CargoLockPolicy | None = None,
    rekey_source: PolicyBundle | None = None,
    measured: list[CloneFamily] | None = None,
) -> PolicyDiff:
    """Compares parsed effective values of `old` (target) vs `new` (proposed) policy bundles."""
    loosened, tightened = [], []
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
    if oc.compression != nc.compression:
        changes = tightened if nc.compression == "warn" else loosened
        changes.append(f"config.size.compression changed ({oc.compression} -> {nc.compression})")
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

    # The canonical value retains slot order and category, but ignores profile and selector order.
    for name in resolver_changes(oc, nc):
        loosened.append(f"layers.{name} ownership configuration changed")
    for name in config_remainder(oc, nc):
        loosened.append(f"config.{name} changed")
    cargo_old = oc.cargo_lock if cargo_before is None else cargo_before
    cargo_loosened, cargo_tightened = diff_cargo_policy(cargo_old, nc.cargo_lock)
    loosened.extend(cargo_loosened)
    tightened.extend(cargo_tightened)
    diff_ci(oc.ci, nc.ci, loosened, tightened)
    if oc.layer_rules or nc.layer_rules:
        _diff_layer_rules(oc, nc, loosened, tightened)
    for key in sorted(new.layer_edges - old.layer_edges):
        loosened.append(f"layer_edge {key.canonical_json()} added")
    for key in sorted(old.layer_edges - new.layer_edges):
        tightened.append(f"layer_edge {key.canonical_json()} retired")

    if old.has_baseline and not new.has_baseline:
        loosened.append("baseline.toml deleted")
    elif old.baseline_doc is not None and new.baseline_doc is not None:
        obw, obf = _baseline_limits(old)
        nbw, nbf = _baseline_limits(new)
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
        if rekey_source and _baseline_moved(rekey_source, old):
            moved = {f.id for f, prior in zip(old_fams, rekey_source.baseline_families) if f != prior}
            caps = {f.id: f.tokens for f in new_fams if f.id in moved}
            try:
                preview = canonical_rekey(rekey_source, old, measured or [], caps)
                if (new.baseline_text or "").encode() != preview:
                    loosened.append("persisted baseline rekey differs from canonical preview")
            except ValueError as exc:
                loosened.append(str(exc))
        old_by_members = {frozenset(f.members): f for f in old_fams}
        matched_old_ids: set[str] = set()
        for nf in new_fams:
            nf_set = frozenset(nf.members)
            exact = old_by_members.get(nf_set)
            if exact is not None and exact.id not in matched_old_ids:
                matched_old_ids.add(exact.id)
                if retag and nf.tokens != exact.tokens:
                    loosened.append(f"clone_family `{nf.id}` re-measured"
                        f" ({exact.tokens} {old_tag} tokens -> {nf.tokens} {new_tag} tokens)")
                elif nf.tokens > exact.tokens:
                    loosened.append(f"clone_family `{nf.id}` tokens raised ({exact.tokens} -> {nf.tokens})")
                elif nf.tokens < exact.tokens:
                    tightened.append(f"clone_family `{nf.id}` tokens lowered ({exact.tokens} -> {nf.tokens})")
            elif retag:
                loosened.append(f"clone_family `{nf.id}` appears under {new_tag}"
                    f" ({nf.tokens} tokens, {len(nf.members)} fns)")
            else:
                loosened.append(f"clone_family `{nf.id}` added, duplicated, or changed members")
        for of in old_fams:
            if of.id not in matched_old_ids:
                gone.append(f"clone_family `{of.id}` vanishes under {new_tag}"
                    f" (was {of.tokens} {old_tag} tokens)" if retag else f"clone_family `{of.id}` retired")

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
            o_ac = set(oentry.get("acyclic", ()))
            n_ac = set(nentry.get("acyclic", ()))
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
    diff_test_policy(
        oc, nc,
        old.baseline_doc.get("tests") if old.baseline_doc is not None else None,
        new.baseline_doc.get("tests") if new.baseline_doc is not None else None,
        loosened, tightened,
    )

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
                loosened.append(f"waivers.toml extended expires on `{wid}`"
                    f" ({o_exp.isoformat()} -> {n_exp.isoformat()})")
            elif n_exp < o_exp:
                tightened.append(f"waivers.toml shortened expires on `{wid}`"
                    f" ({o_exp.isoformat()} -> {n_exp.isoformat()})")
        except ValueError:
            loosened.append(f"waivers.toml mutated expires on `{wid}`")
    for wid in sorted(set(old_waivers_by_id) - seen_new_ids):
        tightened.append(f"waivers.toml deleted waiver `{wid}`")

    return PolicyDiff(loosened=tuple(loosened), tightened=tuple(tightened), changed_files=changed_policy_files)


def detector_migration_findings(
    old: PolicyBundle, new: PolicyBundle, functions: list[FuncInfo], new_fams: list[CloneFamily],
) -> list[Finding]:
    """Check exact remeasurement on a policy-only detector migration."""
    return evaluate_detector_migration(
        detect_clones(functions, detector=old.detector), new_fams, old.baseline_families, old.variants,
        new.baseline_families, new.variants, old_tag=old.detector, new_tag=new.detector,
    )


def verify_bootstrap_consistency(
    pP: PolicyBundle,
    cur_fams: list[CloneFamily],
    cur_cycles: dict[str, CycleSummary],
    cur_supps: dict[str, int], cur_tests: Mapping[str, tuple[int, int]] | None = None,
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
    if _baseline_limits(pP) != (pP.config.warn_lines, pP.config.fail_lines):
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-bootstrap-inconsistent", BASELINE_REL, 1, "limits",
                f"warn={pP.config.warn_lines}, fail={pP.config.fail_lines}",
                f"warn={_baseline_limits(pP)[0]}, fail={_baseline_limits(pP)[1]}",
                "bootstrap baseline [limits] must match config.toml [size]",
                anchor="bootstrap\x00limits",
            )
        )
    fresh = pP.detector == DETECTOR_VERSION
    if not fresh or [(f.id, f.tokens, f.members) for f in pP.baseline_families] != [
        (f.id, f.tokens, f.members) for f in cur_fams
    ]:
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
        rec: dict[str, Any] = {"modules": int(e["modules"]), "in_cycle": int(e["in_cycle"]),
            "acyclic": sorted(e["acyclic"])}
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
        findings.append(Finding(
            "HARD FAIL", "goodfence-bootstrap-inconsistent", BASELINE_REL, 1, "suppressions",
            str(expected_supps), str(actual_supps),
            "bootstrap baseline [suppressions] does not match fresh `goodfence init`",
            anchor="bootstrap\x00suppressions"))
    if cur_tests is not None:
        exp_t = {k: (int(v[0]), int(v[1])) for k, v in sorted(cur_tests.items())}
        act_t = {k: (int(v["active_tests"]), int(v["assert_calls"])) for k, v in sorted((pP.baseline_doc.get("tests") or {}).items())}
        if act_t != exp_t:
            findings.append(Finding("HARD FAIL", "goodfence-bootstrap-inconsistent", BASELINE_REL, 1, "tests",
                ", ".join(f"{k}=({a}, {b})" for k, (a, b) in exp_t.items()), ", ".join(f"{k}=({a}, {b})" for k, (a, b) in act_t.items()),
                "bootstrap baseline [tests] does not match fresh `goodfence init`", anchor="bootstrap\x00tests"))
    return findings
