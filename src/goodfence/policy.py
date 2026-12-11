"""Policy Authority v2 orchestrator: CI target-tip gate, prospective merge evaluation, and local pins."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
import datetime
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from goodfence.agent.safeio import (
    UnsafePathError,
    ensure_state_dir_identity,
    read_state_file,
    safe_read_repo_file,
    state_dir_path,
    safe_rmw_repo_file,
    safe_write_repo_file,
    validate_git_admin_paths,
)
from goodfence.baseline import BASELINE_REL, WAIVERS_REL
from goodfence.clones import detect_clones, evaluate_clones
from goodfence.config import CONFIG_REL, GoodfenceConfig, matches_any_glob
from goodfence.cycles import compute_all_cycles, evaluate_cycles
from goodfence.git_io import (
    compute_prospective_merge_tree,
    git_added_lines_by_file,
    git_diff_name_status_z,
    is_git_repo,
    is_shallow_repo,
    list_tree_entries,
    read_blobs_batch,
    resolve_commit,
    resolve_git_toplevel,
    resolve_merge_base,
    resolve_target_ref,
    run_git,
    track_worktree_reads,
    verify_worktree_reads,
    walk_tree_files,
)
from goodfence.langs import LANG_REGISTRY, resolve_langs, scan_files, scan_repository
from goodfence.model import CloneFamily, CycleSummary, Finding, SITED_RULES, ScanSnapshot
from goodfence.policy_diff import (
    POLICY_FILES,
    POLICY_FILE_SET,
    PolicyBundle,
    PolicyDiff,
    check_tree_policy_aliases,
    check_worktree_policy_aliases,
    detector_migration_findings,
    diff_policies,
    effective_fail_lines,
    effective_warn_lines,
    load_policy_from_tree,
    load_policy_from_worktree,
    policy_pin_entry,
    read_worktree_policy_file,
    verify_bootstrap_consistency,
)
from goodfence.policy_rename import remap_policy_for_renames
from goodfence.ratchet import (
    Waiver,
    apply_waivers_tracked,
    evaluate_file_sizes,
    evaluate_scan_warnings,
    load_and_check_waivers,
    scan_diff_test_skips,
)
from goodfence.suppressions import evaluate_suppressions

POLICY_STATE_RULES: frozenset[str] = frozenset({"goodfence-waiver-expired", "goodfence-variant-stale"})
PIN_REL = "goodfence-policy-pin.json"

__all__ = [
    "POLICY_FILES",
    "PolicyBundle",
    "PolicyCheckOutcome",
    "PolicyDiff",
    "check_tree_policy_aliases",
    "check_worktree_policy_aliases",
    "diff_policies",
    "evaluate_policy_check",
    "load_policy_from_tree",
    "load_policy_from_worktree",
    "pin_file_path",
    "snapshot_worktree_policy_pin",
    "update_local_policy_pin_file",
    "verify_local_policy_pin",
    "write_local_policy_pin",
]


def _policy_reason_anchor(reason: str) -> str:
    """Extracts the stable policy key named by a loosening reason (stripping trailing value deltas)."""
    base = re.sub(r"\s*\([^)]*\)$", "", reason).strip()
    return base or reason


def _missing_baseline_finding() -> Finding:
    return Finding(
        "HARD FAIL",
        "goodfence-baseline-invalid",
        BASELINE_REL,
        1,
        BASELINE_REL,
        "initialized baseline",
        "missing",
        "run `goodfence init`",
        anchor=f"{BASELINE_REL}\x00missing",
    )


@dataclass(frozen=True)
class PolicyCheckOutcome:
    """Complete result from Policy Authority v2 evaluation."""

    findings: list[Finding]
    waived_notes: list[str]
    notices: list[str]
    advisory_banner: list[str]
    mode: str
    policy_digest: str
    meta: dict[str, Any]
    fatal_error: str | None = None


def evaluate_snapshot_against_policy(
    snap: ScanSnapshot,
    cur_fams: list[CloneFamily],
    cur_cycles: dict[str, CycleSummary],
    added_lines: dict[str, list[tuple[int, str]]],
    policy: PolicyBundle,
    *,
    as_of: datetime.date,
    base_policy: PolicyBundle | None = None,
    enforce_variant_authority: bool = True,
    include_policy_state_findings: bool = True,
    head_sources: Mapping[str, str | bytes] | None = None,
) -> tuple[list[Finding], list[str], list[Waiver]]:
    """Evaluates a scanned codebase snapshot against one PolicyBundle."""
    findings: list[Finding] = list(policy.errors)
    if not policy.has_baseline or policy.baseline_doc is None:
        if not any(f.file == BASELINE_REL for f in findings):
            findings.append(_missing_baseline_finding())
        return findings, [], []

    wav_has_err = any(f.file == WAIVERS_REL for f in policy.errors)
    active_waivers, waiver_findings = load_and_check_waivers(
        policy.waivers_text,
        as_of=as_of,
        waivers_raw=None if wav_has_err else policy.waivers_raw,
        waiver_indices=None if wav_has_err else policy.waiver_indices,
    )
    findings.extend(
        waiver_findings if include_policy_state_findings else [f for f in waiver_findings if f.rule not in POLICY_STATE_RULES]
    )

    raw_findings: list[Finding] = []
    clone_findings, _ = evaluate_clones(
        cur_fams,
        policy.baseline_families,
        policy.variants,
        base_bl=base_policy.baseline_families if base_policy is not None and base_policy.has_baseline else None,
        base_variants=base_policy.variants if base_policy is not None else policy.variants,
        enforce_variant_authority=enforce_variant_authority,
    )
    raw_findings.extend(
        clone_findings if include_policy_state_findings else [f for f in clone_findings if f.rule not in POLICY_STATE_RULES]
    )
    raw_findings.extend(
        evaluate_cycles(
            cur_cycles,
            policy.baseline_doc.get("cycles") or {},
            base_bl_cycles=(
                (base_policy.baseline_doc.get("cycles") or {})
                if base_policy is not None and base_policy.baseline_doc is not None
                else None
            ),
            gate_langs=policy.config.cycles_gate,
        )
    )
    raw_findings.extend(
        evaluate_suppressions(
            snap.suppression_counts,
            policy.baseline_doc.get("suppressions") or {},
            base_bl_supps=(
                (base_policy.baseline_doc.get("suppressions") or {})
                if base_policy is not None and base_policy.baseline_doc is not None
                else None
            ),
            hits=snap.suppressions,
            added_lines=added_lines,
        )
    )
    raw_findings.extend(
        evaluate_file_sizes(
            snap.file_line_counts,
            warn_lines=effective_warn_lines(policy),
            hard_fail_lines=effective_fail_lines(policy),
        )
    )
    raw_findings.extend(scan_diff_test_skips(added_lines, head_sources=head_sources))
    raw_findings.extend(evaluate_scan_warnings(snap))

    kept, notes, used_ids = apply_waivers_tracked(raw_findings, active_waivers)
    findings.extend(kept)
    if include_policy_state_findings:
        for w in active_waivers:
            if w.id not in used_ids:
                findings.append(
                    Finding(
                        "WARN", "goodfence-waiver-unused", WAIVERS_REL, 1, w.id,
                        "matching finding", "0 matches",
                        f"unused waiver `{w.id}` for rule `{w.rule}` (expires {w.expires.isoformat()})",
                        anchor=f"{w.row_index}\x00{w.id}",
                    )
                )
    return findings, notes, active_waivers


# ---------------------------------------------------------------------------
# Local-mode per-worktree SHA-256 + mode pins
# ---------------------------------------------------------------------------


def _resolve_local_pin_target(
    repo: Path, *, create: bool = False,
) -> tuple[Path, str, tuple[int, int] | None] | None:
    """Unified pin location for BOTH readers and writers: validated worktree git dir, or `0700` state dir fallback."""
    toplevel = resolve_git_toplevel(repo)
    if toplevel is None:
        return None
    try:
        admin = validate_git_admin_paths(toplevel)
        return admin.worktree_git_dir, PIN_REL, admin.identity
    except UnsafePathError:
        repo_hash = hashlib.sha256(os.fsencode(toplevel)).hexdigest()
        try:
            root, identity = (ensure_state_dir_identity("pins", repo=toplevel) if create else
                              (state_dir_path("pins"), None))
            return root, f"{repo_hash}.json", identity
        except (UnsafePathError, OSError):
            return None


def pin_file_path(repo: Path) -> Path | None:
    target = _resolve_local_pin_target(repo)
    return (target[0] / target[1]) if target is not None else None


def snapshot_worktree_policy_pin(repo: Path) -> dict[str, dict[str, Any]]:
    """Computes `{rel: {present, mode, sha256}}` over the 4 policy files without following symlinks."""
    return {rel: policy_pin_entry(*read_worktree_policy_file(repo, rel)) for rel in POLICY_FILES}


def write_local_policy_pin(repo: Path) -> Path | None:
    """Writes per-worktree local policy pin (path, mode, SHA-256) atomically via safeio."""
    target = _resolve_local_pin_target(repo, create=True)
    if target is None:
        return None
    pin_root, pin_rel, identity = target
    try:
        body = json.dumps({"schema": 1, "files": snapshot_worktree_policy_pin(repo)}, indent=2, sort_keys=True) + "\n"
        return safe_write_repo_file(pin_root, pin_rel, body, mode=0o644 if pin_rel == PIN_REL else 0o600,
                                    root_identity=identity, enforce_mode=pin_rel != PIN_REL)
    except (OSError, ValueError):
        return None


def update_local_policy_pin_file(repo: Path, *rel_paths: str) -> Path | None:
    """Atomically updates ONLY the `rel_paths` hash/mode entries inside the existing per-worktree policy pin."""
    target = _resolve_local_pin_target(repo, create=True)
    if target is None:
        return None
    pin_root, pin_rel, identity = target
    if not set(rel_paths) <= POLICY_FILE_SET:
        return None

    def _update(existing: str) -> str:
        doc = json.loads(existing) if existing.strip() else {}
        if not isinstance(doc, dict) or not isinstance(doc.get("files"), dict):
            raise ValueError("existing local policy pin is missing or malformed")
        files_tbl = dict(doc["files"])
        files_tbl.update((rel, policy_pin_entry(*read_worktree_policy_file(repo, rel))) for rel in rel_paths)
        return json.dumps({"schema": 1, "files": files_tbl}, indent=2, sort_keys=True) + "\n"

    try:
        pin_path, _ = safe_rmw_repo_file(
            pin_root, pin_rel, _update, default_mode=0o644 if pin_rel == PIN_REL else 0o600,
            root_identity=identity, enforce_mode=pin_rel != PIN_REL, repo=repo,
        )
        return pin_path
    except (OSError, ValueError, RecursionError):
        return None


def _drift(rel: str, expected: str, actual: str, detail: str, *, symbol: str | None = None) -> Finding:
    return Finding("HARD FAIL", "goodfence-policy-drift", rel, 1, symbol or rel, expected, actual, detail, anchor=f"{rel}\x00{symbol or rel}")


def verify_local_policy_pin(
    repo: Path, *, files: Sequence[str] = POLICY_FILES,
    current: dict[str, dict[str, Any]] | None = None,
) -> list[Finding]:
    """Checks local `.goodfence/*.toml` files against per-worktree pin; fails closed on missing/malformed pin or mismatch."""
    hint = "run `goodfence policy accept` on an interactive TTY"
    target = _resolve_local_pin_target(repo)
    try:
        if target is None:
            raise FileNotFoundError("no pin location")
        root, name, identity = target
        raw = (safe_read_repo_file(root, name, root_identity=identity) if identity is not None
               else read_state_file("pins", name, repo=repo))
        pinned = json.loads(raw.decode("utf-8"))
        pinned_files = pinned.get("files") if isinstance(pinned, dict) else None
    except FileNotFoundError:
        return [_drift(CONFIG_REL, "existing local policy pin", "missing pin file", f"local mode requires a valid policy pin; {hint}", symbol="policy-pin")]
    except (OSError, ValueError, RecursionError) as exc:
        return [_drift(CONFIG_REL, "valid pin JSON", str(exc), hint, symbol="policy-pin")]
    if not isinstance(pinned_files, dict) or not all(
        isinstance(k, str) and isinstance(v, dict) for k, v in pinned_files.items()
    ):
        return [_drift(CONFIG_REL, "valid pin JSON `files` dict[str, dict]", f"malformed pin `files` ({type(pinned_files).__name__})", hint, symbol="policy-pin")]

    if current is None:
        try:
            current = snapshot_worktree_policy_pin(repo)
        except OSError as exc:
            return [_drift(CONFIG_REL, "readable local policy", str(exc), hint, symbol="policy-pin")]
    findings: list[Finding] = []
    for rel in files:
        exp = pinned_files.get(rel)
        act = current[rel]
        if not isinstance(exp, dict):
            findings.append(_drift(rel, "pinned entry in goodfence-policy-pin.json", "missing from pin", f"local policy pin is incomplete; {hint}"))
        elif act != exp:
            findings.append(
                _drift(
                    rel,
                    f"mode={exp.get('mode')} sha={str(exp.get('sha256') or 'absent')[:12]}",
                    f"mode={act.get('mode')} sha={(act.get('sha256') or 'absent')[:12]}",
                    f"local policy drifted from pin; {hint}",
                )
            )
    return findings


def _scan_for_policy(
    repo: Path,
    cfg: GoodfenceConfig,
    cli_langs: str | None,
    *,
    tree_oid: str | None = None,
) -> tuple[ScanSnapshot | None, dict[str, str], str | None]:
    langs = (
        resolve_langs(cli_langs)
        if (cli_langs and cli_langs != "auto")
        else resolve_langs(cfg.languages if isinstance(cfg.languages, str) else list(cfg.languages))
    )
    if tree_oid is None:
        snap = scan_repository(repo, langs, config=cfg)
        all_files = {rel: src for lfiles in snap.files_by_lang.values() for rel, src in lfiles.items()}
        return snap, all_files, None

    exts = frozenset(ext for lang in langs for ext in LANG_REGISTRY[lang][0])
    tree_files, err = walk_tree_files(
        repo, tree_oid, exts,
        exclude_dirs=cfg.exclude_dirs, generated_globs=cfg.generated_globs, vendor_globs=cfg.vendor_globs,
    )
    if err is not None:
        return None, {}, err
    return scan_files(tree_files, langs, config=cfg), tree_files, None


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    # Policy evaluations of the same violation can pick different sites. Prefer the lowest source site.
    best: dict[tuple[object, ...], tuple[tuple[bool, str, int], Finding]] = {}
    for f in findings:
        site = () if f.rule in SITED_RULES else (f.file, f.line)
        key = (f.severity, f.rule, *site, f.symbol, f.expected, f.actual, f.anchor)
        rank = (f.file in (BASELINE_REL, ".") and f.line == 1, f.file, f.line)
        cur = best.get(key)
        if cur is None or rank < cur[0]:
            best[key] = (rank, f)
    return sorted((f for _, f in best.values()), key=lambda f: f.sort_key())


def _meta_of(snap: ScanSnapshot, cycles: dict[str, CycleSummary]) -> dict[str, Any]:
    return {
        "files_by_lang": {k: len(v) for k, v in sorted(snap.files_by_lang.items())},
        "unresolved_edges": {pkg: c.unresolved_edges for pkg, c in sorted(cycles.items()) if c.unresolved_edges > 0},
    }


def _fatal(message: str, mode: str = "team", digest: str = "") -> PolicyCheckOutcome:
    return PolicyCheckOutcome([], [], [], [], mode, digest, {}, fatal_error=message)


def _build_advisory_banner(mode: str, active_waivers: list[Waiver], head_vars: list[dict[str, Any]]) -> list[str]:
    if mode != "local":
        return []
    lines: list[str] = []
    if active_waivers or head_vars:
        lines.append(
            f"[LOCAL MODE ADVISORY] .goodfence/ is local-only: {len(active_waivers)} active waiver(s), "
            f"{len(head_vars)} variant(s) (non-team advisory; widening requires interactive TTY)"
        )
    for w in active_waivers:
        lines.append(
            f"  active waiver `{w.id}`: rule={w.rule} symbol={w.symbol} expires={w.expires.isoformat()} reason={w.reason}"
        )
    for idx, vr in enumerate(head_vars):
        lines.append(
            f"  active variant[{idx}]: tokens={vr.get('tokens')} signed={vr.get('signed', '')!r} reason={vr.get('reason', '')}"
        )
    return lines


def _load_head_sources_for_diff(
    repo: Path,
    target_commit: str,
    added_lines: dict[str, list[tuple[int, str]]],
    *,
    tree_oid: str | None = None,
    diff_entries: list[tuple[str, str, str]] | None = None,
) -> tuple[dict[str, bytes], str | None]:
    """Loads full changed file bytes for newline checks and multi-line test skip lexing."""
    if diff_entries is None:
        diff_entries, diff_err = git_diff_name_status_z(repo, target_commit, tree_oid)
        if diff_err is not None:
            return {}, diff_err
    paths = sorted(set(added_lines) | {new for status, _, new in diff_entries if status != "D"})
    if not paths:
        return {}, None
    out: dict[str, bytes] = {}
    if tree_oid is not None:
        entries, err = list_tree_entries(repo, tree_oid)
        if err is not None:
            return {}, err
        tree_map = {rel: (mode, obj_type, oid) for mode, obj_type, oid, rel in entries}
        wanted: list[tuple[str, str]] = []
        for rel in paths:
            meta = tree_map.get(rel)
            if meta is None:
                continue
            mode, obj_type, oid = meta
            if obj_type == "blob" and mode in ("100644", "100755"):
                wanted.append((rel, oid))
        blobs, berr = read_blobs_batch(repo, [oid for _, oid in wanted])
        if berr is not None:
            return {}, berr
        for rel, oid in wanted:
            if oid not in blobs:
                return {}, f"missing git blob `{oid}` for `{rel}`"
            out[rel] = blobs[oid]
        return out, None

    for rel in paths:
        fpath = repo / rel
        if fpath.is_file() and not fpath.is_symlink():
            try:
                out[rel] = fpath.read_bytes()
            except OSError as exc:
                return {}, f"cannot read changed file `{rel}`: {exc}"
    return out, None


def _evaluate_bootstrap(
    *,
    repo: Path,
    cli_langs: str | None,
    target_commit: str,
    tree_P: str | None,
    pP: PolicyBundle,
    today: datetime.date,
) -> PolicyCheckOutcome:
    if not pP.has_baseline:
        return PolicyCheckOutcome([_missing_baseline_finding()], [], [], [], pP.config.mode, pP.digest, {})
    try:
        snap_P, _, scan_err = _scan_for_policy(repo, pP.config, cli_langs, tree_oid=tree_P)
    except ValueError as exc:
        return _fatal(str(exc), pP.config.mode, pP.digest)
    if scan_err or snap_P is None:
        return _fatal(scan_err or "scan failed", pP.config.mode, pP.digest)
    cur_fams = detect_clones(snap_P.functions, detector=pP.detector)
    cur_cycles = compute_all_cycles(snap_P.graphs)
    added_lines, diff_err = git_added_lines_by_file(repo, target_commit, head_tree=tree_P)
    if diff_err:
        return _fatal(diff_err, pP.config.mode, pP.digest)

    head_sources, hs_err = _load_head_sources_for_diff(repo, target_commit, added_lines, tree_oid=tree_P)
    if hs_err:
        return _fatal(hs_err, pP.config.mode, pP.digest)
    boot_findings = verify_bootstrap_consistency(pP, cur_fams, cur_cycles, snap_P.suppression_counts)
    eval_findings, waived_notes, _ = evaluate_snapshot_against_policy(
        snap_P, cur_fams, cur_cycles, added_lines, pP,
        as_of=today, base_policy=None, enforce_variant_authority=False, head_sources=head_sources,
    )
    all_findings = _dedupe_findings(boot_findings + eval_findings)
    notices = (
        ["[BOOTSTRAP] target has no `.goodfence/`; initial policy is consistent and requires owner review"]
        if not any(f.severity == "HARD FAIL" for f in all_findings)
        else []
    )
    return PolicyCheckOutcome(all_findings, waived_notes, notices, [], pP.config.mode, pP.digest, _meta_of(snap_P, cur_cycles))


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


def evaluate_policy_check(
    repo: Path,
    cli_langs: str | None,
    *,
    target_ref: str | None = None,
    ci_mode: bool = False,
    as_of: datetime.date | None = None,
    apply_rename_map: bool = True,
) -> PolicyCheckOutcome:
    """Executes full Policy Authority v2 evaluation for both `--ci` and local/team CLI checks."""
    today = as_of or datetime.date.today()
    if not repo.exists() or not repo.is_dir():
        return _fatal("repository root does not exist or is not a directory")

    if ci_mode:
        if not target_ref or not target_ref.strip():
            return _fatal("`--ci` requires an explicit `--target <ref>` (cannot trust PR-controlled config target)")
        if not is_git_repo(repo):
            return _fatal("not a git repository")
        if is_shallow_repo(repo):
            return _fatal("shallow clone detected (`--is-shallow-repository=true`): fetch full history before running CI check")
        target_commit, t_err = resolve_commit(repo, target_ref.strip())
        if t_err or target_commit is None:
            return _fatal(t_err or f"cannot resolve target `{target_ref}`")
        tree_P, p_err = compute_prospective_merge_tree(repo, target_commit, "HEAD")
        if p_err or tree_P is None:
            return _fatal(p_err or "failed to compute prospective merge tree")

        alias_P, a_err = check_tree_policy_aliases(repo, tree_P)
        if a_err:
            return _fatal(a_err)
        alias_T, at_err = check_tree_policy_aliases(repo, target_commit)
        if at_err:
            return _fatal(at_err)
        if alias_P or alias_T:
            return PolicyCheckOutcome(_dedupe_findings(alias_P + alias_T), [], [], [], "team", "", {})

        pT, pT_err = load_policy_from_tree(repo, target_commit)
        if pT_err or pT is None:
            return _fatal(pT_err or "failed to load target policy")
        pP, pP_err = load_policy_from_tree(repo, tree_P)
        if pP_err or pP is None:
            return _fatal(pP_err or "failed to load proposed policy")
        if pP.errors:
            return PolicyCheckOutcome(_dedupe_findings(list(pP.errors)), [], [], [], pP.config.mode, pP.digest, {})
        if not pT.present:
            return _evaluate_bootstrap(repo=repo, cli_langs=cli_langs, target_commit=target_commit, tree_P=tree_P, pP=pP, today=today)
        return _evaluate_against_target(
            repo=repo, cli_langs=cli_langs, target_commit=target_commit, tree_P=tree_P,
            pT=pT, pP=pP, today=today, apply_rename_map=apply_rename_map,
        )

    # Non-CI working-tree check
    with track_worktree_reads() as wt_reads:
        outcome = _evaluate_worktree_check(
            repo=repo, cli_langs=cli_langs, target_ref=target_ref,
            today=today, apply_rename_map=apply_rename_map,
        )
        if outcome.fatal_error is None:
            try:
                verify_worktree_reads(wt_reads)
            except ValueError as exc:
                return _fatal(str(exc), outcome.mode, outcome.policy_digest)
        return outcome


def _evaluate_worktree_check(
    *,
    repo: Path,
    cli_langs: str | None,
    target_ref: str | None,
    today: datetime.date,
    apply_rename_map: bool,
) -> PolicyCheckOutcome:
    wt_aliases = check_worktree_policy_aliases(repo)
    if wt_aliases:
        return PolicyCheckOutcome(_dedupe_findings(wt_aliases), [], [], [], "team", "", {})

    pin_snapshot: dict[str, dict[str, Any]] = {}
    pP = load_policy_from_worktree(repo, pin_snapshot=pin_snapshot)
    if pP.errors:
        cfg_errs = [f for f in pP.errors if f.file == CONFIG_REL]
        if cfg_errs:
            return _fatal(cfg_errs[0].actual, "team", pP.digest)
        return PolicyCheckOutcome(_dedupe_findings(list(pP.errors)), [], [], [], pP.config.mode, pP.digest, {})
    if not pP.has_baseline:
        return PolicyCheckOutcome([_missing_baseline_finding()], [], [], [], pP.config.mode, pP.digest, {})

    if not is_git_repo(repo):
        if target_ref:
            return _fatal(f"`--target {target_ref}` specified on a non-git directory", pP.config.mode, pP.digest)
        try:
            snap_P, _, scan_err = _scan_for_policy(repo, pP.config, cli_langs, tree_oid=None)
        except ValueError as exc:
            return _fatal(str(exc), pP.config.mode, pP.digest)
        if scan_err or snap_P is None:
            return _fatal(scan_err or "scan failed", pP.config.mode, pP.digest)
        cur_fams = detect_clones(snap_P.functions, detector=pP.detector)
        cur_cycles = compute_all_cycles(snap_P.graphs)
        eval_findings, waived_notes, active_waivers = evaluate_snapshot_against_policy(
            snap_P, cur_fams, cur_cycles, {}, pP,
            as_of=today, base_policy=None, enforce_variant_authority=False, head_sources={},
        )
        advisory = _build_advisory_banner(pP.config.mode, active_waivers, pP.variants)
        return PolicyCheckOutcome(_dedupe_findings(eval_findings), waived_notes, [], advisory, pP.config.mode, pP.digest, _meta_of(snap_P, cur_cycles))

    if is_shallow_repo(repo):
        return _fatal("shallow clone detected (`--is-shallow-repository=true`): fetch full history before running goodfence check", pP.config.mode, pP.digest)

    target_ref = (target_ref or "").strip() or None
    anchored = _anchored_non_ci_target(repo) if target_ref is None else None
    res_target, rt_err = resolve_target_ref(repo, cli_target=target_ref, config_target=anchored or pP.config.target)
    if rt_err or res_target is None:
        return _fatal(rt_err or "missing target ref", pP.config.mode, pP.digest)
    target_commit, tc_err = resolve_commit(repo, res_target)
    if tc_err or target_commit is None:
        return _fatal(tc_err or f"cannot resolve `{res_target}`", pP.config.mode, pP.digest)

    alias_T, at_err = check_tree_policy_aliases(repo, target_commit)
    if at_err:
        return _fatal(at_err, pP.config.mode, pP.digest)
    if alias_T:
        return PolicyCheckOutcome(_dedupe_findings(alias_T), [], [], [], "team", pP.digest, {})

    pT, pT_err = load_policy_from_tree(repo, target_commit)
    if pT_err or pT is None:
        return _fatal(pT_err or "failed to read target policy", pP.config.mode, pP.digest)
    team_mode = anchored is not None or pP.config.mode == "team" or (pT.present and pT.config.mode == "team")
    if team_mode and target_ref is None and target_commit == resolve_commit(repo, "HEAD")[0]:
        remote = _origin_target(repo)
        protected_commit = resolve_commit(repo, remote)[0] if remote else None
        if (
            protected_commit is not None and protected_commit != target_commit
            or protected_commit is None and res_target in ("HEAD", "@", "HEAD~0", "HEAD^0")
        ):
            return _fatal(f"self-referential team target `{res_target}`: configure a protected branch", "team", pP.digest)

    merge_base, mb_err = resolve_merge_base(repo, target_commit)
    if mb_err or merge_base is None:
        return _fatal(mb_err or f"cannot resolve merge-base with `{res_target}`", pP.config.mode, pP.digest)

    if merge_base == target_commit:
        p_mb = pT
    else:
        alias_mb, amb_err = check_tree_policy_aliases(repo, merge_base)
        if amb_err:
            return _fatal(amb_err, pP.config.mode, pP.digest)
        if alias_mb:
            return PolicyCheckOutcome(_dedupe_findings(alias_mb), [], [], [], "team", pP.digest, {})
        p_mb_loaded, p_mb_err = load_policy_from_tree(repo, merge_base)
        if p_mb_err or p_mb_loaded is None:
            return _fatal(p_mb_err or "failed to read merge-base policy", pP.config.mode, pP.digest)
        p_mb = p_mb_loaded

    # If protected target tip specifies team mode, IGNORE worktree mode and enforce team Policy Authority!
    # Diff non-CI worktree against merge_base (using p_mb when present/team) so stale-branch main commits never cause reverse diffs.
    if pT.present and pT.config.mode == "team":
        ref_policy = p_mb if (p_mb.present and p_mb.config.mode == "team" and not p_mb.errors) else pT
        return _evaluate_against_target(
            repo=repo, cli_langs=cli_langs, target_commit=merge_base, tree_P=None,
            pT=ref_policy, pP=pP, today=today, apply_rename_map=apply_rename_map,
        )

    if pP.config.mode == "local":
        pin_findings = verify_local_policy_pin(repo, current=pin_snapshot)
        _, ns_err = git_diff_name_status_z(repo, merge_base, None)
        if ns_err is not None:
            return _fatal(ns_err, pP.config.mode, pP.digest)
        try:
            snap_P, _, scan_err = _scan_for_policy(repo, pP.config, cli_langs, tree_oid=None)
        except ValueError as exc:
            return _fatal(str(exc), pP.config.mode, pP.digest)
        if scan_err or snap_P is None:
            return _fatal(scan_err or "scan failed", pP.config.mode, pP.digest)
        cur_fams = detect_clones(snap_P.functions, detector=pP.detector)
        cur_cycles = compute_all_cycles(snap_P.graphs)
        added_lines, d_err = git_added_lines_by_file(repo, merge_base)
        if d_err:
            return _fatal(d_err, pP.config.mode, pP.digest)
        head_sources, hs_err = _load_head_sources_for_diff(repo, merge_base, added_lines)
        if hs_err:
            return _fatal(hs_err, pP.config.mode, pP.digest)
        eval_findings, waived_notes, active_waivers = evaluate_snapshot_against_policy(
            snap_P, cur_fams, cur_cycles, added_lines, pP,
            as_of=today, base_policy=None, enforce_variant_authority=False, head_sources=head_sources,
        )
        advisory = _build_advisory_banner(pP.config.mode, active_waivers, pP.variants)
        return PolicyCheckOutcome(_dedupe_findings(pin_findings + eval_findings), waived_notes, [], advisory, pP.config.mode, pP.digest, _meta_of(snap_P, cur_cycles))

    if not pT.present:
        return _evaluate_bootstrap(repo=repo, cli_langs=cli_langs, target_commit=merge_base, tree_P=None, pP=pP, today=today)
    ref_policy = p_mb if (p_mb.present and not p_mb.errors) else pT
    return _evaluate_against_target(
        repo=repo, cli_langs=cli_langs, target_commit=merge_base, tree_P=None,
        pT=ref_policy, pP=pP, today=today, apply_rename_map=apply_rename_map,
    )


def _evaluate_against_target(
    *,
    repo: Path,
    cli_langs: str | None,
    target_commit: str,
    tree_P: str | None,
    pT: PolicyBundle,
    pP: PolicyBundle,
    today: datetime.date,
    apply_rename_map: bool,
) -> PolicyCheckOutcome:
    """Shared Policy Authority v2 gate comparing target tip `pT` against prospective merge/worktree `pP`."""
    diff_entries, diff_err = git_diff_name_status_z(repo, target_commit, tree_P, rename_threshold=90)
    if diff_err is not None:
        return _fatal(diff_err, pT.config.mode, pT.digest)

    all_changed = {p for st, old_p, new_p in diff_entries for p in ((old_p, new_p) if st.startswith("R") else (new_p,))}
    policy_changed = sorted(all_changed & POLICY_FILE_SET)
    touched = all_changed - POLICY_FILE_SET
    non_policy_changed = bool(touched)
    rename_map = {
        old_p: new_p for st, old_p, new_p in diff_entries
        if st.startswith("R") and old_p != new_p and not ({old_p, new_p} <= POLICY_FILE_SET)
    }

    protected_mixed: list[Finding] = []
    protected_notices: list[str] = []
    if guard := pT.config.protected_globs:
        protected = sorted(p for p in touched if matches_any_glob(p, guard))
        if len(protected) < len(touched):
            protected_mixed = [
                Finding(
                    "HARD FAIL", "goodfence-policy-mixed", path, 1, "protected-path",
                    "separate change containing only protected paths",
                    f"changed with {len(touched) - len(protected)} unprotected path(s)",
                    "paths matching `protected_globs` cannot be combined with other changes",
                    anchor=f"protected\x00{path}",
                )
                for path in protected
            ]
        else:
            protected_notices = [f"[OWNER REVIEW REQUIRED] protected path changed: {path}" for path in protected]

    repairing_target = bool(pT.errors)
    if repairing_target and (pP.errors or non_policy_changed):
        return PolicyCheckOutcome(_dedupe_findings(list(pT.errors)), [], [], [], pT.config.mode, pT.digest, {})

    try:
        snap_P_pP, files_P_pP, err_pP = _scan_for_policy(repo, pP.config, cli_langs, tree_oid=tree_P)
    except ValueError as exc:
        return _fatal(str(exc), pT.config.mode, pT.digest)
    if err_pP or snap_P_pP is None:
        return _fatal(err_pP or "scan failed", pT.config.mode, pT.digest)

    cur_fams_pP = detect_clones(snap_P_pP.functions, detector=pP.detector)
    cur_cycles_pP = compute_all_cycles(snap_P_pP.graphs)

    pT_eff = pT
    if apply_rename_map and rename_map:
        all_exts = frozenset(ext for exts, _ in LANG_REGISTRY.values() for ext in exts)
        files_T, t_walk_err = walk_tree_files(
            repo, target_commit, all_exts,
            exclude_dirs=pT.config.exclude_dirs, generated_globs=pT.config.generated_globs, vendor_globs=pT.config.vendor_globs,
        )
        if t_walk_err is not None:
            return _fatal(t_walk_err, pT.config.mode, pT.digest)
        pT_eff = remap_policy_for_renames(pT, rename_map, files_T, files_P_pP)
        # Unchanged policy files describe the target tree and share its rename mapping.
        if pP.baseline_text == pT.baseline_text and pP.baseline_doc and pT_eff.baseline_doc:
            pP = replace(pP, baseline_doc={
                **pP.baseline_doc,
                "cycles": pT_eff.baseline_doc["cycles"],
                "suppressions": pT_eff.baseline_doc["suppressions"],
            }, baseline_families=pT_eff.baseline_families)
        if pP.variants_text == pT.variants_text:
            pP = replace(pP, variants=pT_eff.variants)
        if pP.waivers_text == pT.waivers_text:
            pP = replace(pP, waivers_raw=pT_eff.waivers_raw)

    existing_pkgs = set(cur_cycles_pP.keys()) | set(snap_P_pP.suppression_counts.keys())
    existing_mods = {pkg: set(c.acyclic) | set(c.cyclic) for pkg, c in cur_cycles_pP.items()}
    pdiff = PolicyDiff((), (), ()) if repairing_target else diff_policies(
        pT_eff, pP, existing_pkgs=existing_pkgs, existing_mods=existing_mods,
        changed_policy_files=tuple(policy_changed),
    )
    added_lines, add_err = git_added_lines_by_file(repo, target_commit, head_tree=tree_P)
    if add_err is not None:
        return _fatal(add_err, pT.config.mode, pT.digest)
    head_sources, hs_err = _load_head_sources_for_diff(
        repo, target_commit, added_lines, tree_oid=tree_P, diff_entries=diff_entries,
    )
    if hs_err is not None:
        return _fatal(hs_err, pT.config.mode, pT.digest)
    meta = _meta_of(snap_P_pP, cur_cycles_pP)

    # Case A: Loosening + any non-.goodfence/ change -> HARD FAIL goodfence-policy-mixed
    if pdiff.loosened and non_policy_changed:
        findings = [
            Finding(
                "HARD FAIL", "goodfence-policy-mixed", CONFIG_REL, 1, "policy-diff",
                "separate policy-only PR for loosening", reason,
                "policy loosening cannot be combined with non-.goodfence/ changes",
                anchor=_policy_reason_anchor(reason),
            )
            for reason in pdiff.loosened
        ] + protected_mixed
        wav_has_err = any(f.file == WAIVERS_REL for f in pP.errors)
        _, wav_errs = load_and_check_waivers(
            pP.waivers_text,
            as_of=today,
            waivers_raw=None if wav_has_err else pP.waivers_raw,
            waiver_indices=None if wav_has_err else pP.waiver_indices,
        )
        findings.extend(f for f in wav_errs if f.rule == "goodfence-baseline-invalid")
        if pP.variants != pT_eff.variants:
            # Here only signed row authority matters. Clone ceilings may be in different units.
            var_findings, _ = evaluate_clones(
                [], [], pP.variants, base_variants=pT_eff.variants,
            )
            findings.extend(f for f in var_findings if f.rule == "goodfence-variant-unsigned-new")
        return PolicyCheckOutcome(_dedupe_findings(findings), [], [], [], pT.config.mode, pT.digest, meta)

    # Case B: Policy-only loosening or repair -> validate pP and request owner review.
    if not non_policy_changed and (repairing_target or pdiff.loosened):
        findings_pP, waived_notes, _ = evaluate_snapshot_against_policy(
            snap_P_pP, cur_fams_pP, cur_cycles_pP, added_lines, pP,
            as_of=today, base_policy=None, enforce_variant_authority=False,
            include_policy_state_findings=True, head_sources=head_sources,
        )
        if repairing_target:
            notices = ["[OWNER REVIEW REQUIRED] policy-only repair of invalid target policy"]
        else:
            notices = [f"[OWNER REVIEW REQUIRED] policy-only loosening: {reason}" for reason in pdiff.loosened]
        if pT_eff.baseline_doc and pP.baseline_doc and pT_eff.detector != pP.detector:
            # Checked on the tags themselves, after waivers were applied: neither a "repair" nor a waiver skips it.
            old_snap = snap_P_pP
            if pT_eff.config != pP.config:
                old_snap, _, err_pT = _scan_for_policy(repo, pT_eff.config, cli_langs, tree_oid=tree_P)
                if err_pT or old_snap is None:
                    return _fatal(err_pT or "scan failed", pT.config.mode, pT.digest)
            findings_pP += detector_migration_findings(pT_eff, pP, old_snap.functions, cur_fams_pP)
            if repairing_target:
                notices.append(f"[OWNER REVIEW REQUIRED] baseline detector changed ({pT_eff.detector} -> {pP.detector})")
        return PolicyCheckOutcome(_dedupe_findings(findings_pP), waived_notes, notices, [], pP.config.mode, pP.digest, meta)

    # Case C: Non-loosening -> check(P, pT_eff) when code changed (excluding policy-state) + always check(P, pP)
    all_findings: list[Finding] = list(protected_mixed)
    waived_notes: list[str] = []
    if non_policy_changed:
        if (pT_eff.config, pT_eff.detector) == (pP.config, pP.detector):
            snap_P_pT, cur_fams_pT, cur_cycles_pT = snap_P_pP, cur_fams_pP, cur_cycles_pP
        else:
            snap_P_pT, _, err_pT = _scan_for_policy(repo, pT_eff.config, cli_langs, tree_oid=tree_P)
            if err_pT or snap_P_pT is None:
                return _fatal(err_pT or "scan failed", pT.config.mode, pT.digest)
            cur_fams_pT = detect_clones(snap_P_pT.functions, detector=pT_eff.detector)
            cur_cycles_pT = compute_all_cycles(snap_P_pT.graphs)
        findings_pT, notes_pT, _ = evaluate_snapshot_against_policy(
            snap_P_pT, cur_fams_pT, cur_cycles_pT, added_lines, pT_eff,
            as_of=today, base_policy=pT_eff, enforce_variant_authority=True,
            include_policy_state_findings=False, head_sources=head_sources,
        )
        all_findings.extend(findings_pT)
        waived_notes.extend(notes_pT)

    findings_pP, notes_pP, _ = evaluate_snapshot_against_policy(
        snap_P_pP, cur_fams_pP, cur_cycles_pP, added_lines, pP,
        as_of=today, base_policy=pT_eff, enforce_variant_authority=True,
        include_policy_state_findings=True, head_sources=head_sources,
    )
    all_findings.extend(findings_pP)
    for n in notes_pP:
        if n not in waived_notes:
            waived_notes.append(n)

    notices = [f"[TIGHTENED] {t}" for t in pdiff.tightened] + protected_notices
    if pdiff.changed_files and not pdiff.tightened:
        notices.append(f"[POLICY EDITED] Changed policy files: {', '.join(pdiff.changed_files)}")
    return PolicyCheckOutcome(_dedupe_findings(all_findings), waived_notes, notices, [], pP.config.mode, pT.digest, meta)
