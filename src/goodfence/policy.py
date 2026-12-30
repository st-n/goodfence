"""Policy Authority v2 orchestrator: CI target-tip gate, prospective merge evaluation, and local pins."""

from __future__ import annotations

from dataclasses import replace
import datetime
import functools
from pathlib import Path
from types import MappingProxyType
from typing import Any

from goodfence.agent.safeio import safe_rmw_repo_file
from goodfence.baseline import BASELINE_REL
from goodfence.blob_facts import RawBlob
from goodfence.clones import detect_clones
from goodfence.config import CONFIG_REL, GoodfenceConfig, NewerPolicyError
from goodfence.config_values import SHADER_LANGS, matches_guard as matches_any_glob
from goodfence.cycles import compute_all_cycles
from goodfence.engine_config import EngineOptions
from goodfence.git_io import (
    compute_prospective_merge_tree, git_added_lines_by_file, git_diff_name_status_z, is_git_repo, is_shallow_repo,
    list_tree_entries, irregular_path, read_blobs_batch, resolve_commit, resolve_merge_base, resolve_target_ref,
    track_worktree_reads, verify_worktree_reads, walk_tree_files,
)
from goodfence.git_records import Comparison
from goodfence.langs._unity_index import role_losses, unity_index
from goodfence.langs.python import track_python_tokenization
from goodfence.langs.registry import LANG_REGISTRY, scan_files, scan_repository
from goodfence.layer_config import LAYER_RULE_INTEGRITY, compact_json, derived_protected_globs
from goodfence.layers import LayerInputReadError, LayerSnapshot, engine_context
from goodfence.lockfile_config import CargoLockPolicy
from goodfence.model import (
    Finding, LayerKey, ScanSnapshot, UnityIndex, _dedupe_findings as _dedupe_findings,
)
from goodfence.policy_changes import (
    CargoPlan as CargoPlan,
    CargoResult as CargoResult,
    FeatureState,
    bootstrap_cargo_diff,
    evaluate_cargo as evaluate_cargo,
    lease_findings as lease_findings,
    load_diff_sources,
    open_feature_state,
    plan_cargo as plan_cargo,
    run_cargo_check, run_feature_checks,
    run_lease,
    verify_lease_final,
)
from goodfence.policy_diff import (
    POLICY_FILES, POLICY_FILE_SET, PolicyBundle, PolicyDiff, _authority_errors,
    _anchored_non_ci_target as _anchored_non_ci_target,
    _attached_team_target as _attached_team_target,
    _origin_target as _origin_target,
    _team_policy_at as _team_policy_at,
    canonical_rekey, check_tree_policy_aliases, check_worktree_policy_aliases, compression_entries, cpp_config_error,
    detector_migration_findings, diff_policies, effective_fail_lines, effective_warn_lines,
    load_policy_from_tree, load_policy_from_worktree,
    policy_pin_entry as policy_pin_entry,
    policy_scan_matches,
    read_worktree_policy_file as read_worktree_policy_file,
    resolve_policy_langs, verify_bootstrap_consistency,
)
from goodfence.policy_paths import changed_aliases
from goodfence.policy_eval import (
    POLICY_STATE_RULES as POLICY_STATE_RULES,
    PolicyCheckOutcome as PolicyCheckOutcome,
    _base_policy, _build_advisory_banner, _policy_link,
    _fatal,
    _layer_notices,
    _comparison_base, _meta_of, _self_check,
    _missing_baseline_finding,
    evaluate_case_a,
    evaluate_oracle_globs,
    evaluate_snapshot_against_policy as evaluate_snapshot_against_policy,
    mixed_findings_for,
)
from goodfence.policy_layers import _changed_paths, _protected_changes, resolver_changes, unity_transition
from goodfence.policy_pins import (
    PIN_REL as PIN_REL,
    _drift as _drift,
    _resolve_local_pin_target as _resolve_local_pin_target,
    pin_file_path, snapshot_worktree_policy_pin,
    update_local_policy_pin_file as _update_local_policy_pin_file,
    verify_local_policy_pin, write_local_policy_pin,
)
from goodfence.policy_rename import (
    collect_layer_rename_pairs, has_legacy_rename_policy, remap_policy_for_renames,
    transport_layer_policy,
)
from goodfence.ratchet import capture_lexed_head, merge_compression_warnings, scan_diff_test_skips
from goodfence.test_integrity import collect_package_test_counts, read_junit_safe_labeled, scan_diff_test_integrity

__all__ = [
    "POLICY_FILES", "PolicyBundle", "PolicyCheckOutcome", "PolicyDiff", "check_tree_policy_aliases",
    "check_worktree_policy_aliases", "diff_policies", "evaluate_policy_check", "load_policy_from_tree",
    "load_policy_from_worktree", "pin_file_path", "snapshot_worktree_policy_pin",
    "update_local_policy_pin_file", "verify_local_policy_pin", "write_local_policy_pin",
]


def update_local_policy_pin_file(repo: Path, *rel_paths: str) -> Path | None:
    """Update selected pin entries using the policy module's atomic file editor."""
    return _update_local_policy_pin_file(repo, *rel_paths, rmw=safe_rmw_repo_file)


def _scan_for_policy(
    repo: Path, cfg: GoodfenceConfig, cli_langs: str | None, *, tree_oid: str | None = None,
) -> tuple[ScanSnapshot | None, dict[str, str], str | None]:
    langs = resolve_policy_langs(cfg, cli_langs)
    if tree_oid is None or cfg.layer_rules or set(langs).intersection(SHADER_LANGS):
        snap = scan_repository(repo, langs, config=cfg, tree_oid=tree_oid)
        all_files = {rel: src for lfiles in snap.files_by_lang.values() for rel, src in lfiles.items()}
        return snap, all_files, None
    exts = frozenset(ext for lang in langs for ext in LANG_REGISTRY[lang][0])
    raw_blobs: dict[str, RawBlob] = {}
    tree_files, err = walk_tree_files(
        repo, tree_oid, exts, raw_blobs=raw_blobs,
        exclude_dirs=cfg.exclude_dirs, generated_globs=cfg.generated_globs, vendor_globs=cfg.vendor_globs,
    )
    if err is not None:
        return None, {}, err
    return scan_files(tree_files, langs, config=cfg, raw_blobs=raw_blobs), tree_files, None


def _load_head_sources_for_diff(
    repo: Path,
    target_commit: str,
    added_lines: dict[str, list[tuple[int, str]]],
    *,
    tree_oid: str | None = None,
    diff_entries: list[tuple[str, str, str]] | None = None,
    exclude_paths: frozenset[str] = frozenset(),
) -> tuple[dict[str, bytes], str | None]:
    """Loads full changed file bytes for newline checks and multi-line test skip lexing."""
    if diff_entries is None:
        diff_entries, diff_err = git_diff_name_status_z(repo, target_commit, tree_oid)
        if diff_err is not None:
            return {}, diff_err
    paths = sorted((set(added_lines) | {new for status, _, new in diff_entries if status != "D"}) - exclude_paths)
    if not paths:
        return {}, None
    out: dict[str, bytes] = {}
    if tree_oid is not None:
        entries, err = list_tree_entries(repo, tree_oid)
        if err is not None:
            return {}, err
        tree_map = {rel: (mode, obj_type, oid) for mode, obj_type, oid, rel in entries}
        wanted = [
            (rel, oid) for rel in paths
            if (meta := tree_map.get(rel)) is not None
            for mode, obj_type, oid in (meta,)
            if obj_type == "blob" and mode in ("100644", "100755")
        ]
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


def _compression(
    repo: Path, snap: ScanSnapshot, policy: PolicyBundle, target: str | None, tree: str | None,
    entries: list[tuple[str, str, str]] | None, pairs: dict[str, str] | None = None,
    *, target_config: GoodfenceConfig | None = None,
) -> list[Finding]:
    """Advisories run after waiver accounting, against this pass's captured sources."""
    from goodfence.compression import evaluate_compression

    if entries is None and target:
        entries, error = git_diff_name_status_z(repo, target, tree)
        if error:
            return [Finding("WARN", "goodfence-compression-unavailable", ".", 1, ".",
                            "target diff", "comparison unavailable", anchor=".")]
    if entries:
        entries = compression_entries(entries, target_config or policy.config)
        if pairs is None and any(st.startswith("R") for st, _, _ in entries):
            pairs, error = collect_layer_rename_pairs(repo, target, tree, include_staged=tree is None)
            if error:
                pairs = {}  # No proof of a unique predecessor. Assess as additions.
    return evaluate_compression(
        repo, snap, target_oid=target, tree_oid=tree, diff_entries=entries, rename_pairs=pairs or {},
        warn_lines=effective_warn_lines(policy), fail_lines=effective_fail_lines(policy),
    )


def _finalize_outcome(outcome: PolicyCheckOutcome, state: FeatureState) -> PolicyCheckOutcome:
    if outcome.fatal_error is not None:
        return outcome
    if (fatal_msg := verify_lease_final(state)) is not None:
        return _fatal(fatal_msg, outcome.mode, outcome.policy_digest)
    merged = _dedupe_findings([*outcome.findings, *state.lease_findings, *state.cargo_findings, *state.ci_findings])
    notices = [*outcome.notices, *state.cargo_notices, *state.ci_notices]
    if any(f.severity == "HARD FAIL" for f in merged):
        notices = [n for n in notices if not n.startswith("[BOOTSTRAP]")]
    meta = dict(outcome.meta)
    if state.lease_result is not None:
        meta["lease"] = {"base": state.lease_result.base, "touched_files": state.lease_result.touched_files}
    return replace(outcome, findings=merged, notices=notices, meta=meta)


def _evaluate_bootstrap(
    *,
    repo: Path,
    cli_langs: str | None,
    target_commit: str,
    tree_P: str | None,
    pP: PolicyBundle,
    today: datetime.date,
    precomputed_diff: list[tuple[str, str, str]] | None = None,
    feature_state: FeatureState | None = None,
) -> PolicyCheckOutcome:
    state = feature_state if feature_state is not None else FeatureState()
    if precomputed_diff is not None:
        entries = precomputed_diff
    else:
        entries, err = git_diff_name_status_z(repo, target_commit, tree_P)
        if err:
            return _fatal(err, pP.config.mode, pP.digest)

    touched = _changed_paths(entries) - POLICY_FILE_SET
    cargo_res, cargo_err = run_feature_checks(
        repo, target_commit, tree_P, protected=CargoLockPolicy(), proposed=pP.config.cargo_lock,
        proposed_valid=True, touched=touched, diff_entries=entries,
        protected_cfg=None, proposed_cfg=pP.config, state=state,
    )
    if cargo_err or cargo_res is None:
        return _fatal(cargo_err or "Cargo lockfile check failed", pP.config.mode, pP.digest)

    cargo_loosened = bootstrap_cargo_diff(pP.config.cargo_lock)
    cargo_boot_findings = mixed_findings_for(cargo_loosened) if (cargo_loosened and touched) else []
    cargo_boot_notices = (
        [f"[OWNER REVIEW REQUIRED] policy-only loosening: {r}" for r in cargo_loosened]
        if (cargo_loosened and not touched) else []
    )
    if not pP.has_baseline:
        return PolicyCheckOutcome(
            [_missing_baseline_finding(), *cargo_boot_findings], [], [], [], pP.config.mode, pP.digest, {},
        )
    if cargo_res.input_failed:
        return PolicyCheckOutcome(cargo_boot_findings, [], [], [], pP.config.mode, pP.digest, {})

    try:
        snap_P, _, scan_err = _scan_for_policy(repo, pP.config, cli_langs, tree_oid=tree_P)
    except (OSError, ValueError) as exc:
        return _fatal(str(exc), pP.config.mode, pP.digest)
    if scan_err or snap_P is None:
        return _fatal(scan_err or "scan failed", pP.config.mode, pP.digest)
    cur_fams = detect_clones(snap_P.functions, detector=pP.detector)
    cur_cycles = compute_all_cycles(snap_P.graphs)
    added_lines, head_sources, base_sources, diff_err = load_diff_sources(
        repo, target_commit, tree_P, entries, cargo_res,
        load_added=git_added_lines_by_file, load_head=_load_head_sources_for_diff,
    )
    if diff_err:
        return _fatal(diff_err, pP.config.mode, pP.digest)
    cur_tests, _ = collect_package_test_counts(snap_P.files_by_lang)
    boot_findings = verify_bootstrap_consistency(pP, cur_fams, cur_cycles, snap_P.suppression_counts, cur_tests)
    boot_findings.extend(cargo_boot_findings)
    protected_notices = list(cargo_boot_notices)
    om, on = evaluate_oracle_globs(touched, (), pP.config.test_integrity.oracle_globs)
    boot_findings.extend(om); protected_notices.extend(on)
    if pP.config.layer_rules:
        protected, p_notices = _protected_changes(
            touched, (), derived_protected_globs(pP.config.layer_rules), match=matches_any_glob,
        )
        boot_findings.extend(protected)
        protected_notices.extend(p_notices)
        for name in resolver_changes(GoodfenceConfig(), pP.config):
            if not touched:
                protected_notices.append(f"[OWNER REVIEW REQUIRED] bootstrap activation of layers.{name}")
                continue
            boot_findings.append(Finding(
                "HARD FAIL", "goodfence-policy-mixed", CONFIG_REL, 1, f"layers.{name}",
                "policy-only activation", "bootstrap also changes non-policy files",
                f"Activate layers.{name} in a separate policy-only change.", anchor=f"bootstrap\x00layers.{name}",
            ))
        if pP.layer_edges and touched:
            boot_findings.append(Finding(
                "HARD FAIL", "goodfence-policy-mixed", BASELINE_REL, 1, "layer_edge",
                "policy-only bootstrap for layer debt", "bootstrap also changes non-policy files",
                "Adopt existing layer debt in a separate policy-only change.", anchor="bootstrap\x00layer_edge",
            ))
    eval_findings, waived_notes, _ = evaluate_snapshot_against_policy(
        snap_P, cur_fams, cur_cycles, added_lines, pP, as_of=today, base_policy=None, enforce_variant_authority=False,
        head_sources=head_sources, base_sources=base_sources, junit_path=state.junit_path, repo=repo, check_junit=state.enforce_junit,
    )
    if pP.config.compression == "warn":
        eval_findings.extend(_compression(repo, snap_P, pP, target_commit, tree_P, entries))
    eval_findings.extend(_self_check(snap_P, cur_fams, cur_cycles, pP, today))
    all_findings = _dedupe_findings(boot_findings + eval_findings)
    has_hard = any(f.severity == "HARD FAIL" for f in (*all_findings, *state.cargo_findings))
    notices = (
        ["[BOOTSTRAP] target has no `.goodfence/`; initial policy is consistent and requires owner review"]
        + protected_notices
        if not has_hard else []
    )
    return PolicyCheckOutcome(
        all_findings, waived_notes, notices + _layer_notices(snap_P), [],
        pP.config.mode, pP.digest, _meta_of(snap_P, cur_cycles),
    )


def _evaluate_ci(
    *,
    repo: Path,
    cli_langs: str | None,
    target_ref: str | None,
    today: datetime.date,
    apply_rename_map: bool,
    state: FeatureState,
    candidate_tree: str | None = None,
    pinned: PolicyBundle | None = None,
    policy_loader=None,
) -> PolicyCheckOutcome:
    if not target_ref or not target_ref.strip():
        return _fatal("`--ci` requires an explicit `--target <ref>` (cannot trust PR-controlled config target)")
    if not is_git_repo(repo):
        return _fatal("not a git repository")
    if is_shallow_repo(repo):
        return _fatal("shallow clone detected (`--is-shallow-repository=true`):"
            " fetch full history before running CI check")
    target_commit, t_err = resolve_commit(repo, target_ref.strip())
    if t_err or target_commit is None:
        return _fatal(t_err or f"cannot resolve target `{target_ref}`")
    tree_P, p_err = ((candidate_tree, None) if candidate_tree is not None else
                     compute_prospective_merge_tree(repo, target_commit, "HEAD"))
    if p_err or tree_P is None:
        return _fatal(p_err or "failed to compute prospective merge tree")

    diff_entries, diff_err = git_diff_name_status_z(repo, target_commit, tree_P, rename_threshold=90)
    if diff_err is not None:
        return _fatal(diff_err)
    ci_comp = Comparison(target_commit, tree_P, tuple(diff_entries), (), frozenset())
    run_lease(state, expected_base=target_commit, candidate_tree=tree_P, comparison=ci_comp)

    alias_P, a_err = check_tree_policy_aliases(repo, tree_P)
    if a_err:
        aliases = list(changed_aliases(diff_entries, a_err)) if a_err.startswith("Git path collision ") else []
        if aliases:
            return PolicyCheckOutcome(aliases, [], [], [], "team", "", {})
        return _fatal(a_err)
    alias_T, at_err = check_tree_policy_aliases(repo, target_commit)
    if at_err:
        return _fatal(at_err)
    alias_T = [f for f in alias_T if not _policy_link(f)]
    if link := next((f.file for f in alias_P if _policy_link(f)), None):
        return _fatal(f"monitored path is not a regular file: `{link}`")
    if alias_P or alias_T:
        return PolicyCheckOutcome(_dedupe_findings(alias_P + alias_T), [], [], [], "team", "", {})

    policy_loader = policy_loader or load_policy_from_tree
    pT, pT_err = (pinned, None) if pinned else policy_loader(repo, target_commit)
    if pT_err or pT is None:
        return _fatal(pT_err or "failed to load target policy")
    pT = _base_policy(pT)
    pP, pP_err = (pinned, None) if pinned else policy_loader(repo, tree_P)
    if pP_err or pP is None:
        return _fatal(pP_err or "failed to load proposed policy")
    if pP.errors:
        if pT.present and not pT.errors and pT.config.cargo_lock.enabled:
            _, cargo_err = run_cargo_check(
                repo, target_commit, tree_P,
                protected=pT.config.cargo_lock, proposed=CargoLockPolicy(),
                proposed_valid=False, policy_only=False, diff_entries=diff_entries, state=state,
            )
            if cargo_err:
                return _fatal(cargo_err, pP.config.mode, pP.digest)
        return PolicyCheckOutcome(_authority_errors(pP, pT), [], [], [], pP.config.mode, pP.digest, {})
    if error := irregular_path(repo, POLICY_FILE_SET, tree_P):
        return _fatal(error)
    if not pT.present:
        return _evaluate_bootstrap(
            repo=repo, cli_langs=cli_langs, target_commit=target_commit, tree_P=tree_P,
            pP=pP, today=today, precomputed_diff=diff_entries, feature_state=state,
        )
    return _evaluate_against_target(
        repo=repo, cli_langs=cli_langs, target_commit=target_commit, tree_P=tree_P,
        pT=pT, pP=pP, today=today, apply_rename_map=apply_rename_map,
        cargo_protected=pT.config.cargo_lock, precomputed_diff=diff_entries, feature_state=state,
    )


def evaluate_commit(repo: Path, base: str, candidate: str, pinned: PolicyBundle | None, loader) -> PolicyCheckOutcome:
    """Run CI on immutable, already planned trees in a private object view."""
    state = FeatureState(enforce_junit=False)
    result = _evaluate_ci(
        repo=repo, cli_langs=None, target_ref=base, today=datetime.date.today(),
        apply_rename_map=True, state=state, candidate_tree=candidate, pinned=pinned, policy_loader=loader,
    )
    return _finalize_outcome(result, state)


def evaluate_policy_check(
    repo: Path,
    cli_langs: str | None,
    *,
    target_ref: str | None = None,
    ci_mode: bool = False,
    as_of: datetime.date | None = None,
    apply_rename_map: bool = True, lease_path: str | None = None, lease_session: Any = None, junit_path: str | None = None,
) -> PolicyCheckOutcome:
    """Executes full Policy Authority v2 evaluation for both `--ci` and local/team CLI checks."""
    today = as_of or datetime.date.today()
    if not repo.exists() or not repo.is_dir():
        return _fatal("repository root does not exist or is not a directory")
    repo, state, sess_err = open_feature_state(repo, lease_path, lease_session)
    if sess_err is not None:
        return _fatal(sess_err)
    state.junit_path = junit_path
    try:
        if ci_mode:
            outcome = _evaluate_ci(
                repo=repo, cli_langs=cli_langs, target_ref=target_ref,
                today=today, apply_rename_map=apply_rename_map, state=state,
            )
            return _finalize_outcome(outcome, state)
        with track_python_tokenization():
            with track_worktree_reads(defer_layer_listing=True) as wt_reads:
                outcome = _evaluate_worktree_check(
                    repo=repo, cli_langs=cli_langs, target_ref=target_ref,
                    today=today, apply_rename_map=apply_rename_map, state=state,
                )
                if outcome.fatal_error is None:
                    try:
                        verify_worktree_reads(wt_reads)
                    except (ValueError, OSError) as exc:
                        return _fatal(str(exc), outcome.mode, outcome.policy_digest)
                return _finalize_outcome(outcome, state)
    except NewerPolicyError as exc:
        return _fatal(str(exc), "team")
    finally:
        if state.owns_session and state.lease_session is not None:
            state.lease_session.close()


def _evaluate_worktree_check(
    *,
    repo: Path,
    cli_langs: str | None,
    target_ref: str | None,
    today: datetime.date,
    apply_rename_map: bool,
    state: FeatureState,
) -> PolicyCheckOutcome:
    run_lease(state)
    wt_aliases = check_worktree_policy_aliases(repo)
    if link := next((f.file for f in wt_aliases if _policy_link(f)), None):
        return _fatal(f"monitored path is not a regular file: `{link}`")
    if wt_aliases:
        return PolicyCheckOutcome(_dedupe_findings(wt_aliases), [], [], [], "team", "", {})

    pin_snapshot: dict[str, dict[str, Any]] = {}
    pP = load_policy_from_worktree(repo, pin_snapshot=pin_snapshot)
    if pP.errors:
        cfg_errs = [f for f in pP.errors if f.file == CONFIG_REL]
        errors = list(pP.errors)
        if any(f.rule != LAYER_RULE_INTEGRITY for f in cfg_errs):
            if is_git_repo(repo):
                ref = target_ref or _anchored_non_ci_target(repo) or "HEAD"
                errors = _authority_errors(pP, _team_policy_at(repo, ref))
            if not any(f.rule == LAYER_RULE_INTEGRITY for f in errors):
                return _fatal(cfg_errs[0].actual, "team", pP.digest)
        return PolicyCheckOutcome(_dedupe_findings(errors), [], [], [], pP.config.mode, pP.digest, {})
    if is_git_repo(repo) and (error := irregular_path(repo, POLICY_FILE_SET)):
        return _fatal(error)
    if pP.config.cargo_lock.enabled and not is_git_repo(repo):
        return _fatal("Cargo lockfile monitoring requires a Git comparison base.", pP.config.mode, pP.digest)
    if not pP.has_baseline:
        _team_policy_at(repo, target_ref or _anchored_non_ci_target(repo) or "HEAD")  # Raises if an update is needed.
        return PolicyCheckOutcome([_missing_baseline_finding()], [], [], [], pP.config.mode, pP.digest, {})

    if not is_git_repo(repo):
        if target_ref:
            return _fatal(f"`--target {target_ref}` specified on a non-git directory", pP.config.mode, pP.digest)
        try:
            snap_P, _, scan_err = _scan_for_policy(repo, pP.config, cli_langs, tree_oid=None)
        except (OSError, ValueError) as exc:
            return _fatal(str(exc), pP.config.mode, pP.digest)
        if scan_err or snap_P is None:
            return _fatal(scan_err or "scan failed", pP.config.mode, pP.digest)
        cur_fams = detect_clones(snap_P.functions, detector=pP.detector)
        cur_cycles = compute_all_cycles(snap_P.graphs)
        eval_findings, waived_notes, active_waivers = evaluate_snapshot_against_policy(
            snap_P, cur_fams, cur_cycles, {}, pP, as_of=today, base_policy=None,
            enforce_variant_authority=False, head_sources={}, junit_path=state.junit_path, repo=repo,
        )
        if pP.config.compression == "warn":
            eval_findings.extend(_compression(repo, snap_P, pP, None, None, None))
        advisory = _build_advisory_banner(pP.config.mode, active_waivers, pP.variants)
        return PolicyCheckOutcome(_dedupe_findings(eval_findings), waived_notes,
            _layer_notices(snap_P), advisory, pP.config.mode, pP.digest, _meta_of(snap_P, cur_cycles))

    if is_shallow_repo(repo):
        return _fatal("shallow clone detected (`--is-shallow-repository=true`):"
            " fetch full history before running goodfence check", pP.config.mode, pP.digest)

    target_ref = (target_ref or "").strip() or None
    anchored = _anchored_non_ci_target(repo) if target_ref is None else None
    if pP.config.mode == "team" and pP.config.cargo_lock.enabled and target_ref is None and anchored is None:
        cfg_target = _origin_target(repo)
        if cfg_target is None:
            return _fatal(
                "enabled team Cargo lockfile monitoring requires an independently anchored target "
                "(--target, team attachment, origin remote, or committed team policy)",
                "team", pP.digest,
            )
    else:
        cfg_target = anchored or pP.config.target
    res_target, rt_err = resolve_target_ref(repo, cli_target=target_ref, config_target=cfg_target)
    if rt_err or res_target is None:
        return _fatal(rt_err or "missing target ref", pP.config.mode, pP.digest)
    target_commit, tc_err = resolve_commit(repo, res_target)
    if tc_err or target_commit is None:
        return _fatal(tc_err or f"cannot resolve `{res_target}`", pP.config.mode, pP.digest)

    alias_T, at_err = check_tree_policy_aliases(repo, target_commit)
    if at_err:
        return _fatal(at_err, pP.config.mode, pP.digest)
    if alias_T := [f for f in alias_T if not _policy_link(f)]:
        return PolicyCheckOutcome(_dedupe_findings(alias_T), [], [], [], "team", pP.digest, {})

    pT, pT_err = load_policy_from_tree(repo, target_commit)
    if pT_err or pT is None:
        return _fatal(pT_err or "failed to read target policy", pP.config.mode, pP.digest)
    pT = _base_policy(pT)
    team_mode = anchored is not None or pP.config.mode == "team" or (pT.present and pT.config.mode == "team")
    if team_mode and target_ref is None and target_commit == resolve_commit(repo, "HEAD")[0]:
        remote = _origin_target(repo)
        protected_commit = resolve_commit(repo, remote)[0] if remote else None
        if (
            protected_commit is not None and protected_commit != target_commit
            or protected_commit is None and res_target in ("HEAD", "@", "HEAD~0", "HEAD^0")
        ):
            return _fatal(f"self-referential team target `{res_target}`: configure a protected branch",
                "team", pP.digest)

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
    # Compare against the merge base to avoid reversing unrelated main commits.
    if pT.present and pT.config.mode == "team":
        ref_policy = p_mb if (p_mb.present and p_mb.config.mode == "team" and not p_mb.errors) else pT
        return _evaluate_against_target(
            repo=repo, cli_langs=cli_langs, target_commit=merge_base, tree_P=None,
            pT=ref_policy, pP=pP, today=today, apply_rename_map=apply_rename_map, target_tip=target_commit,
            cargo_protected=pT.config.cargo_lock, cargo_diff_before=p_mb.config.cargo_lock, feature_state=state,
        )

    if pP.config.mode == "local":
        pin_findings = verify_local_policy_pin(repo, current=pin_snapshot)
        entries, ns_err = git_diff_name_status_z(repo, merge_base, None)
        if ns_err is not None:
            return _fatal(ns_err, pP.config.mode, pP.digest)
        local_prot = (
            pP.config.cargo_lock if not pin_findings
            else (p_mb.config.cargo_lock if p_mb.present and not p_mb.errors
                  else (pT.config.cargo_lock if pT.present and not pT.errors else CargoLockPolicy()))
        )
        local_touched = _changed_paths(entries) - POLICY_FILE_SET
        cargo_res, cargo_err = run_feature_checks(
            repo, merge_base, None, protected=local_prot, proposed=pP.config.cargo_lock,
            proposed_valid=True, touched=local_touched, policy_only=not local_touched and not pin_findings,
            diff_entries=entries, protected_cfg=None, proposed_cfg=pP.config, state=state,
        )
        if cargo_err or cargo_res is None:
            return _fatal(cargo_err or "Cargo lockfile check failed", pP.config.mode, pP.digest)
        if cargo_res.input_failed:
            return PolicyCheckOutcome(pin_findings, [], [], [], pP.config.mode, pP.digest, {})
        try:
            ref = p_mb if p_mb.present and not p_mb.errors else pT
            if not ref.errors:
                resolve_policy_langs(ref.config, cli_langs)
            resolve_policy_langs(pP.config, cli_langs)
            _, failures, notices = _unity_check(repo, merge_base, None, ref, pP, entries)
            if failures:
                return PolicyCheckOutcome(pin_findings + failures, [], [], [], pP.config.mode, pP.digest, {})
            snap_P, _, scan_err = _scan_for_policy(repo, pP.config, cli_langs, tree_oid=None)
        except (OSError, ValueError) as exc:
            return _fatal(str(exc), pP.config.mode, pP.digest)
        if scan_err or snap_P is None:
            return _fatal(scan_err or "scan failed", pP.config.mode, pP.digest)
        cur_fams = detect_clones(snap_P.functions, detector=pP.detector)
        cur_cycles = compute_all_cycles(snap_P.graphs)
        added_lines, head_sources, base_sources, d_err = load_diff_sources(
            repo, merge_base, None, entries, cargo_res,
            load_added=git_added_lines_by_file, load_head=_load_head_sources_for_diff,
        )
        if d_err:
            return _fatal(d_err, pP.config.mode, pP.digest)
        oracle_mixed, oracle_notices = evaluate_oracle_globs(local_touched, (), pP.config.test_integrity.oracle_globs)
        eval_findings, waived_notes, active_waivers = evaluate_snapshot_against_policy(
            snap_P, cur_fams, cur_cycles, added_lines, pP, as_of=today, base_policy=None, enforce_variant_authority=False,
            head_sources=head_sources, base_sources=base_sources, junit_path=state.junit_path, repo=repo,
        )
        if pP.config.compression == "warn":
            eval_findings.extend(_compression(
                repo, snap_P, pP, target_commit, None, entries if target_commit == merge_base else None,
            ))
        advisory = _build_advisory_banner(pP.config.mode, active_waivers, pP.variants)
        return PolicyCheckOutcome(_dedupe_findings(pin_findings + oracle_mixed + eval_findings), waived_notes,
            notices + oracle_notices + _layer_notices(snap_P), advisory, pP.config.mode, pP.digest, _meta_of(snap_P, cur_cycles))

    if not pT.present:
        return _evaluate_bootstrap(
            repo=repo, cli_langs=cli_langs, target_commit=merge_base, tree_P=None,
            pP=pP, today=today, feature_state=state,
        )
    ref_policy = p_mb if (p_mb.present and not p_mb.errors) else pT
    return _evaluate_against_target(
        repo=repo, cli_langs=cli_langs, target_commit=merge_base, tree_P=None,
        pT=ref_policy, pP=pP, today=today, apply_rename_map=apply_rename_map, target_tip=target_commit,
        cargo_protected=pT.config.cargo_lock, cargo_diff_before=p_mb.config.cargo_lock, feature_state=state,
    )


def _unity_inventory(repo: Path, cfg: GoodfenceConfig, tree: str | None) -> UnityIndex | LayerInputReadError:
    snapshot = LayerSnapshot(repo, cfg, tree_oid=tree)
    rules = tuple(rule for rule in cfg.layer_rules if "csharp" in rule.langs)
    try:
        return unity_index(engine_context(snapshot, cfg, rules))
    except LayerInputReadError as exc:
        if exc.fatal:
            raise
        return exc
    finally:
        snapshot.verify()


def _unity_check(repo, target, tree, before: PolicyBundle, after: PolicyBundle, entries):
    """Compare metadata under target authority, independently of permission transport."""
    cfg = before.config
    if not cfg.engine.csharp.unity:
        return None, [], []
    pairs = {}
    if any(status.startswith("R") for status, _, _ in entries):
        pairs, error = collect_layer_rename_pairs(repo, target, tree, include_staged=tree is None)
        if error:
            raise ValueError(error)
    prior = _unity_inventory(repo, cfg, target)
    current = _unity_inventory(repo, cfg, tree)
    if isinstance(current, LayerInputReadError):
        symbol = compact_json(("", "csharp", current.path, current.cause))
        failure = Finding("HARD FAIL", LAYER_RULE_INTEGRITY, current.path, 1, symbol,
                          "valid Unity metadata", current.cause, anchor=symbol)
        return pairs, [failure], []
    repair = isinstance(prior, LayerInputReadError)
    rows = () if repair else role_losses(
        prior, current, pairs,
        extra_source=frozenset(r.from_role for r in cfg.layer_rules if r.from_role),
        extra_dest=frozenset(r.to_role for r in cfg.layer_rules if r.to_role),
    )
    if any(old != new and old.lower().endswith(".cs") for old, new, *_ in rows):
        # A similarity pass can label reordered lines R100. -M100% only pairs identical blobs.
        entries, error = git_diff_name_status_z(repo, target, tree, rename_threshold=100)
        if error:
            raise ValueError(error)
    changed = _changed_paths(entries) & POLICY_FILE_SET
    failures, notices = unity_transition(
        target, rows, entries, changed, before.config_text, after.config_text,
        repair=repair, policy_edit=cfg != after.config,
    )
    return pairs, failures, notices


def _map_target(repo, target, policy, langs, pairs, snapshot, files):
    prior, sources, error = _scan_for_policy(repo, policy.config, langs, tree_oid=target)
    if error or prior is None:
        raise ValueError(error or "cannot scan rekey source")
    return remap_policy_for_renames(policy, pairs, sources, files, snapshots=(prior, snapshot))


def rekey_preview(repo: Path, target_ref: str, tree: str | None = None, *, caps=None) -> bytes:
    """Return canonical baseline bytes for a proposed tree (default live worktree). Never writes policy."""
    target, error = resolve_commit(repo, target_ref)
    if error or target is None:
        raise ValueError(error or "missing target")
    policy, error = load_policy_from_tree(repo, target)
    if error or policy is None or policy.errors or not policy.has_baseline:
        raise ValueError(error or "invalid rekey target policy")
    changes, error = git_diff_name_status_z(repo, target, tree, rename_threshold=90)
    if error:
        raise ValueError(error)
    pairs = {a: b for st, a, b in changes if st.startswith("R")}
    snapshot, files, error = _scan_for_policy(repo, policy.config, None, tree_oid=tree)
    if error or snapshot is None:
        raise ValueError(error or "cannot scan rekey proposal")
    mapped = _map_target(repo, target, policy, None, pairs, snapshot, files)
    if policy.config.layer_rules:
        layer_pairs, error = collect_layer_rename_pairs(repo, target, tree, include_staged=tree is None)
        if error:
            raise ValueError(error)
        mapped, _ = transport_layer_policy(mapped, layer_pairs)
    return canonical_rekey(policy, mapped, detect_clones(snapshot.functions, detector=policy.detector), caps)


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
    target_tip: str | None = None,
    cargo_protected: CargoLockPolicy | None = None,
    cargo_diff_before: CargoLockPolicy | None = None,
    precomputed_diff: list[tuple[str, str, str]] | None = None,
    feature_state: FeatureState | None = None,
) -> PolicyCheckOutcome:
    """Shared Policy Authority v2 gate comparing target tip `pT` against prospective merge/worktree `pP`."""
    state = feature_state if feature_state is not None else FeatureState()
    if precomputed_diff is not None:
        diff_entries = precomputed_diff
    else:
        diff_entries, diff_err = git_diff_name_status_z(repo, target_commit, tree_P, rename_threshold=90)
        if diff_err is not None:
            return _fatal(diff_err, pT.config.mode, pT.digest)

    all_changed = _changed_paths(diff_entries)
    policy_changed = sorted(all_changed & POLICY_FILE_SET)
    touched = all_changed - POLICY_FILE_SET
    non_policy_changed = bool(touched)

    prot_cargo = cargo_protected if cargo_protected is not None else pT.config.cargo_lock
    cargo_res, cargo_err = run_feature_checks(
        repo, target_commit, tree_P, protected=prot_cargo, proposed=pP.config.cargo_lock,
        proposed_valid=not pP.errors, touched=touched, diff_entries=diff_entries,
        protected_cfg=None if pT.errors else pT.config, proposed_cfg=None if pP.errors else pP.config, state=state,
    )
    if cargo_err or cargo_res is None:
        return _fatal(cargo_err or "Cargo lockfile check failed", pT.config.mode, pT.digest)

    cargo_exclusions = cargo_res.excluded_paths
    rename_map = {
        old_p: new_p for st, old_p, new_p in diff_entries
        if st.startswith("R") and old_p != new_p and not ({old_p, new_p} <= POLICY_FILE_SET)
        and old_p not in cargo_exclusions and new_p not in cargo_exclusions
    }
    protected_mixed, protected_notices = _protected_changes(
        touched, pT.config.protected_globs + derived_protected_globs(pT.config.layer_rules),
        derived_protected_globs(pP.config.layer_rules), match=matches_any_glob,
    )
    om, on = evaluate_oracle_globs(touched, pT.config.test_integrity.oracle_globs, pP.config.test_integrity.oracle_globs)
    protected_mixed.extend(om); protected_notices.extend(on)

    repairing_target = bool(pT.errors)
    if repairing_target and (pP.errors or non_policy_changed):
        return PolicyCheckOutcome(_dedupe_findings(list(pT.errors)), [], [], [], pT.config.mode, pT.digest, {})

    if cargo_res.input_failed:
        early = list(pP.errors) + list(protected_mixed)
        if non_policy_changed and not repairing_target:
            early_diff = diff_policies(
                pT, pP, changed_policy_files=tuple(policy_changed), cargo_before=cargo_diff_before,
            )
            early.extend(mixed_findings_for(early_diff.loosened))
        return PolicyCheckOutcome(_dedupe_findings(early), [], [], [], pT.config.mode, pT.digest, {})

    try:
        if not pT.errors:
            resolve_policy_langs(pT.config, cli_langs)
        ownership_pairs, failures, notices = _unity_check(repo, target_commit, tree_P, pT, pP, diff_entries)
        if failures:
            return PolicyCheckOutcome(failures + protected_mixed, [], [], [], pT.config.mode, pT.digest, {})
        protected_notices.extend(notices)
        snap_P_pP, files_P_pP, err_pP = _scan_for_policy(repo, pP.config, cli_langs, tree_oid=tree_P)
    except (OSError, ValueError) as exc:
        return _fatal(str(exc), pT.config.mode, pT.digest)
    if err_pP or snap_P_pP is None:
        return _fatal(err_pP or "scan failed", pT.config.mode, pT.digest)

    cur_fams_pP = detect_clones(snap_P_pP.functions, detector=pP.detector)
    cur_cycles_pP = compute_all_cycles(snap_P_pP.graphs)

    pT_eff = pT
    possible_move = rename_map or any(st == "D" for st, _, _ in diff_entries)
    if apply_rename_map and possible_move and has_legacy_rename_policy(pT) and not repairing_target:
        try:
            pT_eff = _map_target(repo, target_commit, pT, cli_langs, rename_map, snap_P_pP, files_P_pP)
        except (OSError, ValueError) as exc:
            return _fatal(str(exc), pT.config.mode, pT.digest)
    del files_P_pP

    pairs = ownership_pairs if apply_rename_map else {}
    layer_rekeys: dict[LayerKey, LayerKey] = {}
    if apply_rename_map and rename_map and pT.config.layer_rules:
        if pairs is None:
            pairs, error = collect_layer_rename_pairs(repo, target_commit, tree_P, include_staged=tree_P is None)
            if error:
                return _fatal(error, pT.config.mode, pT.digest)
        pT_eff, layer_rekeys = transport_layer_policy(pT_eff, pairs)

    existing_pkgs = set(cur_cycles_pP.keys()) | set(snap_P_pP.suppression_counts.keys())
    existing_mods = {pkg: set(c.acyclic) | set(c.cyclic) for pkg, c in cur_cycles_pP.items()}
    comparison = _comparison_base(pT, pT_eff, pP)
    pdiff = PolicyDiff((), (), ()) if repairing_target else diff_policies(
        comparison, pP, existing_pkgs=existing_pkgs, existing_mods=existing_mods,
        rekey_source=pT, measured=cur_fams_pP,
        changed_policy_files=tuple(policy_changed), cargo_before=cargo_diff_before,
    )
    added_lines, head_sources, base_sources, diff_err = load_diff_sources(
        repo, target_commit, tree_P, diff_entries, cargo_res,
        load_added=git_added_lines_by_file, load_head=_load_head_sources_for_diff,
    )
    if diff_err is not None:
        return _fatal(diff_err, pT.config.mode, pT.digest)
    meta = _meta_of(snap_P_pP, cur_cycles_pP)

    layer_notices = _layer_notices(snap_P_pP)
    closure = _self_check(snap_P_pP, cur_fams_pP, cur_cycles_pP, pP, today)
    # Case A: Loosening + any non-.goodfence/ change -> HARD FAIL goodfence-policy-mixed
    if pdiff.loosened and non_policy_changed:
        findings = evaluate_case_a(pP, pT_eff, pdiff, protected_mixed, snap_P_pP, layer_rekeys, today)
        return PolicyCheckOutcome(_dedupe_findings(findings + closure), [], layer_notices, [], pT.config.mode, pT.digest, meta)

    @functools.cache
    def load_junit() -> tuple[str, bytes]:
        return read_junit_safe_labeled(repo, state.junit_path or "")

    # Case B: Policy-only loosening or repair -> validate pP and request owner review.
    if not non_policy_changed and (repairing_target or pdiff.loosened):
        findings_pP, waived_notes, _ = evaluate_snapshot_against_policy(
            snap_P_pP, cur_fams_pP, cur_cycles_pP, added_lines, pP, as_of=today, base_policy=None,
            enforce_variant_authority=False, include_policy_state_findings=True, head_sources=head_sources,
            base_sources=base_sources, junit_path=state.junit_path, repo=repo, check_junit=state.enforce_junit, junit_loader=load_junit,
        )
        if repairing_target:
            notices = ["[OWNER REVIEW REQUIRED] policy-only repair of invalid target policy"]
        else:
            notices = [f"[OWNER REVIEW REQUIRED] policy-only loosening: {reason}" for reason in pdiff.loosened]
        if pT_eff.baseline_doc and pP.baseline_doc and pT_eff.detector != pP.detector:
            old_snap = snap_P_pP
            old_cfg = pT_eff.config
            if repairing_target:
                old_cfg = replace(old_cfg, layer_rules=(), cpp=None, engine=EngineOptions())
            if old_cfg != pP.config:
                old_snap, _, err_pT = _scan_for_policy(repo, old_cfg, cli_langs, tree_oid=tree_P)
                if err_pT or old_snap is None:
                    return _fatal(err_pT or "scan failed", pT.config.mode, pT.digest)
            findings_pP += detector_migration_findings(pT_eff, pP, old_snap.functions, cur_fams_pP)
            if repairing_target:
                notices.append(f"[OWNER REVIEW REQUIRED] baseline detector changed ({pT_eff.detector} -> {pP.detector})")
        return PolicyCheckOutcome(
            _dedupe_findings(findings_pP + closure), waived_notes, notices + layer_notices, [], pP.config.mode, pP.digest, meta,
        )

    # Case C: Non-loosening -> check(P, pT_eff) when code changed (excluding policy-state) + always check(P, pP)
    shared_sources = MappingProxyType(head_sources)
    shared_base = MappingProxyType(base_sources)

    @functools.cache
    def raw_diff_skips() -> tuple[Finding, ...]:
        with capture_lexed_head() as lexed:
            skips = scan_diff_test_skips(added_lines, head_sources=shared_sources, base_sources=shared_base)
        return tuple(skips) + tuple(scan_diff_test_integrity(shared_sources, shared_base, lexed_head=lexed))

    findings_pP, notes_pP, _ = evaluate_snapshot_against_policy(
        snap_P_pP, cur_fams_pP, cur_cycles_pP, added_lines, pP, as_of=today, base_policy=comparison,
        enforce_variant_authority=True, include_policy_state_findings=True, head_sources=shared_sources,
        layer_rekeys=layer_rekeys, raw_diff_skips=raw_diff_skips, junit_path=state.junit_path, repo=repo, check_junit=state.enforce_junit, junit_loader=load_junit,
    )
    # Local authority uses the merge base. Density always compares with the actual target tip.
    comparing = pP.config.compression == "warn" and (non_policy_changed or target_tip not in (None, target_commit))
    if comparing:
        tip = target_tip or target_commit
        changes = diff_entries if tip == target_commit else None
        if changes is None and apply_rename_map:
            pairs = None
        proposed_warnings = _compression(
            repo, snap_P_pP, pP, tip, tree_P, changes, pairs, target_config=pT.config,
        )
        proposed_counts = snap_P_pP.file_line_counts
        if not non_policy_changed:
            findings_pP.extend(proposed_warnings)
    all_findings: list[Finding] = list(protected_mixed)
    waived_notes: list[str] = []
    if non_policy_changed:
        try:
            same_inputs = policy_scan_matches(pT_eff.config, pP.config, cli_langs)
        except (OSError, ValueError) as exc:
            return _fatal(str(exc), pT.config.mode, pT.digest)
        if same_inputs:
            snap_P_pT, cur_cycles_pT = snap_P_pP, cur_cycles_pP
        else:
            del snap_P_pP, cur_fams_pP, cur_cycles_pP
            try:
                snap_P_pT, _, err_pT = _scan_for_policy(repo, pT_eff.config, cli_langs, tree_oid=tree_P)
            except (OSError, ValueError) as exc:
                return _fatal(str(exc), pT.config.mode, pT.digest)
            if err_pT or snap_P_pT is None:
                return _fatal(err_pT or "scan failed", pT.config.mode, pT.digest)
            layer_notices.extend(n for n in _layer_notices(snap_P_pT) if n not in layer_notices)
            cur_cycles_pT = compute_all_cycles(snap_P_pT.graphs)
        cur_fams_pT = cur_fams_pP if same_inputs and pT_eff.detector == pP.detector else detect_clones(
            snap_P_pT.functions, detector=pT_eff.detector,
        )
        findings_pT, notes_pT, _ = evaluate_snapshot_against_policy(
            snap_P_pT, cur_fams_pT, cur_cycles_pT, added_lines, pT_eff, as_of=today, base_policy=pT_eff,
            enforce_variant_authority=True, include_policy_state_findings=False, head_sources=shared_sources,
            raw_diff_skips=raw_diff_skips, junit_path=state.junit_path, repo=repo, check_junit=state.enforce_junit, junit_loader=load_junit,
        )
        if comparing:
            target_warnings = []
            same_limits = (effective_warn_lines(pT_eff) == effective_warn_lines(pP)
                           and effective_fail_lines(pT_eff) == effective_fail_lines(pP))
            if pT_eff.config.compression == "warn" and not (same_inputs and same_limits):
                target_warnings = _compression(repo, snap_P_pT, pT_eff, tip, tree_P, changes, pairs)
            all_findings.extend(merge_compression_warnings(
                target_warnings, proposed_warnings, proposed_counts, effective_fail_lines(pP),
            ))
        all_findings.extend(findings_pT)
        waived_notes.extend(notes_pT)

    all_findings.extend(findings_pP + closure)
    for n in notes_pP:
        if n not in waived_notes:
            waived_notes.append(n)

    notices = [f"[TIGHTENED] {t}" for t in pdiff.tightened] + protected_notices + layer_notices
    if pdiff.changed_files and not pdiff.tightened:
        notices.append(f"[POLICY EDITED] Changed policy files: {', '.join(pdiff.changed_files)}")
    return PolicyCheckOutcome(_dedupe_findings(all_findings), waived_notes, notices, [], pP.config.mode, pT.digest, meta)
