"""Snapshot evaluation helpers, policy-check outcomes, and advisory builders."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
import datetime
import re
from typing import Any

from goodfence.baseline import BASELINE_REL, WAIVERS_REL
from goodfence.clones import evaluate_clones
from goodfence.config_values import ConfigDiagnostic
from goodfence.script_config import diff_scripts
from goodfence.cycles import evaluate_cycles
from goodfence.layer_config import LAYER_ALL_RULE_IDS, LAYER_RULE_STALE
from goodfence.model import CloneFamily, CycleSummary, Finding, LayerKey, ScanSnapshot, _dedupe_findings
from goodfence.policy_diff import (
    CONFIG_REL,
    PolicyBundle,
    PolicyDiff,
    effective_fail_lines,
    effective_warn_lines,
    policy_layer_findings,
)
from goodfence.ratchet import (
    Waiver,
    apply_waivers_tracked,
    evaluate_file_sizes,
    evaluate_scan_warnings,
    load_and_check_waivers,
    scan_diff_test_skips,
)
from goodfence.langs.registry import SCRIPT_SCANNERS
from goodfence.script_ratchet import evaluate_scripts
from goodfence.suppressions import evaluate_suppressions

POLICY_STATE_RULES: frozenset[str] = frozenset({
    "goodfence-waiver-expired", "goodfence-variant-stale", LAYER_RULE_STALE,
})


def _policy_reason_anchor(reason: str) -> str:
    """Extracts the stable policy key named by a loosening reason (stripping trailing value deltas)."""
    base = re.sub(r"\s*\([^)]*\)$", "", reason).strip()
    return base or reason


def mixed_findings_for(reasons: tuple[str, ...]) -> list[Finding]:
    """Build `goodfence-policy-mixed` findings for policy loosening reasons combined with non-policy changes."""
    return [
        Finding(
            "HARD FAIL", "goodfence-policy-mixed", CONFIG_REL, 1, "policy-diff",
            "separate policy-only PR for loosening", reason,
            "policy loosening cannot be combined with non-.goodfence/ changes",
            anchor=_policy_reason_anchor(reason),
        )
        for reason in reasons
    ]


def evaluate_case_a(
    pP: PolicyBundle,
    pT_eff: PolicyBundle,
    pdiff: PolicyDiff,
    protected_mixed: list[Finding],
    snap_P_pP: ScanSnapshot,
    layer_rekeys: Mapping[LayerKey, LayerKey],
    today: datetime.date,
) -> list[Finding]:
    """Assemble Case A findings when policy loosening is combined with non-policy changes."""
    reasons = list(pdiff.loosened)
    # Expand the field-level remainder into the same individual permission
    # changes reported by the native authority.
    scripts = []
    diff_scripts(pT_eff.config, pP.config, scripts, [])
    if scripts:
        generic = {"config.shell changed", "config.powershell changed", "config.allow_orphan_refs changed"}
        reasons = [r for r in reasons if r not in generic] + scripts
    findings = list(pP.errors) + mixed_findings_for(tuple(reasons)) + protected_mixed
    wav_has_err = any(f.file == WAIVERS_REL for f in pP.errors)
    active_waivers, wav_errs = load_and_check_waivers(
        pP.waivers_text,
        as_of=today,
        waivers_raw=None if wav_has_err else pP.waivers_raw,
        waiver_indices=None if wav_has_err else pP.waiver_indices,
        layer_rules=pP.config.layer_rules,
        layer_edges=pP.layer_edges,
    )
    findings.extend(f for f in wav_errs if f.rule == "goodfence-baseline-invalid")
    if layer_rekeys:
        layer_findings, _, _ = apply_waivers_tracked(
            policy_layer_findings(snap_P_pP, pP, True, layer_rekeys),
            active_waivers,
            layer_rules=pP.config.layer_rules,
            layer_edges=pP.layer_edges,
            as_of=today,
        )
        findings.extend(layer_findings)
    if pP.variants != pT_eff.variants:
        # Here only signed row authority matters. Clone ceilings may be in different units.
        var_findings, _ = evaluate_clones([], [], pP.variants, base_variants=pT_eff.variants)
        findings.extend(f for f in var_findings if f.rule == "goodfence-variant-unsigned-new")
    return _dedupe_findings(findings)


def _missing_baseline_finding() -> Finding:
    return Finding(
        "HARD FAIL", "goodfence-baseline-invalid", BASELINE_REL, 1, BASELINE_REL,
        "initialized baseline", "missing", "run `goodfence init`", anchor=f"{BASELINE_REL}\x00missing",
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

    def __post_init__(self):
        # These schema failures must also return the configuration-error status
        # when the authority loader attaches a layer-integrity diagnostic.
        for error in self.findings:
            if error.file == CONFIG_REL and isinstance(error.actual, ConfigDiagnostic):
                object.__setattr__(self, "fatal_error", error.actual)
                break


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
    base_sources: Mapping[str, str | bytes] | None = None,
    layer_rekeys: Mapping[LayerKey, LayerKey] | None = None,
    raw_diff_skips: Callable[[], tuple[Finding, ...]] | None = None,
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
        layer_rules=policy.config.layer_rules,
        layer_edges=policy.layer_edges,
    )
    findings.extend(
        waiver_findings if include_policy_state_findings
        else [f for f in waiver_findings if f.rule not in POLICY_STATE_RULES]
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
        clone_findings if include_policy_state_findings
        else [f for f in clone_findings if f.rule not in POLICY_STATE_RULES]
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
    raw_findings.extend(
        raw_diff_skips() if raw_diff_skips is not None
        else scan_diff_test_skips(added_lines, head_sources=head_sources, base_sources=base_sources)
    )
    raw_findings.extend(evaluate_scripts(snap, policy.config, added_lines, head_sources, base_sources, SCRIPT_SCANNERS))
    raw_findings.extend(evaluate_scan_warnings(snap))
    raw_findings.extend(policy_layer_findings(snap, policy, include_policy_state_findings, layer_rekeys))

    kept, notes, used_ids = apply_waivers_tracked(
        raw_findings,
        active_waivers,
        layer_rules=policy.config.layer_rules,
        layer_edges=policy.layer_edges,
        as_of=as_of,
    )
    findings.extend(kept)
    if include_policy_state_findings:
        for w in active_waivers:
            if w.id not in used_ids and (
                w.rule not in LAYER_ALL_RULE_IDS or (snap.layers is not None and snap.layers.status == "complete")
            ):
                findings.append(
                    Finding(
                        "WARN", "goodfence-waiver-unused", WAIVERS_REL, 1, w.id,
                        "matching finding", "0 matches",
                        f"unused waiver `{w.id}` for rule `{w.rule}` (expires {w.expires.isoformat()})",
                        anchor=f"{w.row_index}\x00{w.id}",
                    )
                )
    return findings, notes, active_waivers


def _layer_notices(snap: ScanSnapshot) -> list[str]:
    return list(snap.layers.notices) if snap.layers else []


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
            f"  active waiver `{w.id}`: rule={w.rule} symbol={w.symbol} expires={w.expires.isoformat()}"
            f" reason={w.reason}"
        )
    for idx, vr in enumerate(head_vars):
        lines.append(
            f"  active variant[{idx}]: tokens={vr.get('tokens')} signed={vr.get('signed', '')!r}"
            f" reason={vr.get('reason', '')}"
        )
    return lines


def _self_check(snapshot, families, cycles, proposal, today):
    """Evaluate P as its own authority without any incoming diff or permission transport."""
    findings, _, _ = evaluate_snapshot_against_policy(
        snapshot, families, cycles, {}, proposal, base_policy=proposal,
        as_of=today, head_sources={}, raw_diff_skips=tuple,
    )
    return [finding for finding in findings if finding.severity == "HARD FAIL"]

def _comparison_base(target, mapped, proposal):
    """A move alone cannot edit the cycle or suppression policy stored in the proposal."""
    # Only compare permission increases in the generic remainder. The protected
    # scan and evaluation retain the target's original script configuration.
    loose = []
    diff_scripts(mapped.config, proposal.config, loose, [])
    if not loose and mapped.config != proposal.config:
        proposed = proposal.config
        mapped = replace(mapped, config=replace(
            mapped.config, shell=proposed.shell, powershell=proposed.powershell,
            allow_orphan_refs=proposed.allow_orphan_refs,
        ))
    if not (mapped.baseline_doc and proposal.baseline_doc) or mapped.baseline_families != target.baseline_families:
        return mapped
    doc = dict(mapped.baseline_doc)
    for field in ("cycles", "suppressions"):
        original = target.baseline_doc.get(field, {})
        if proposal.baseline_doc.get(field, {}) == original:
            doc[field] = original
    return replace(mapped, baseline_doc=doc)
