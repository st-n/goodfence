"""Dated waiver validation, expiry enforcement, and literal non-waivable rule registry."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import datetime
from typing import Any

from goodfence.agent.prepush_refs import load_toml
from goodfence.layer_config import LAYER_ALL_RULE_IDS, LAYER_RULE_INTEGRITY, LAYER_RULE_STALE, parse_layer_waivers
from goodfence.model import Finding, LayerKey, LayerRule, utc_today

WAIVERS_REL = ".goodfence/waivers.toml"

# Rules that can NEVER be waived by `.goodfence/waivers.toml`.
NON_WAIVABLE_RULES: frozenset[str] = frozenset(
    {
        "goodfence-variant-unsigned-new",
        "goodfence-waiver-expired",
        "goodfence-baseline-invalid",
        "goodfence-policy-mixed",
        "goodfence-policy-alias",
        "goodfence-policy-drift",
        "goodfence-bootstrap-inconsistent",
        "goodfence-detector-migration",
        "goodfence-test-skip-added",
        "goodfence-test-gutted",
        "goodfence-test-surface-dropped",
        "goodfence-test-oracle-touched",
        "goodfence-test-unexecuted",
        "goodfence-gate-bypass-added",
        "goodfence-ci-gate-removed",
        "goodfence-ci-required-missing",
        "goodfence-script-suppression-widened",
        "goodfence-parse-limit",
        "goodfence-bare-cr",
        LAYER_RULE_INTEGRITY,
        LAYER_RULE_STALE,
        "goodfence-lease-out-of-scope",
        "goodfence-lease-new-file-forbidden",
        "goodfence-lease-max-files-exceeded",
        "goodfence-lease-invalid",
        "goodfence-lockfile-package-added",
        "goodfence-lockfile-version-changed",
        "goodfence-lockfile-source-changed",
        "goodfence-lockfile-checksum-changed",
        "goodfence-lockfile-dep-added",
        "goodfence-lockfile-unsupported-version",
        "goodfence-lockfile-missing",
        "goodfence-lockfile-malformed",
        "goodfence-lockfile-limit",
    }
)


@dataclass(frozen=True)
class Waiver:
    """One dated `[[waiver]]` entry from `.goodfence/waivers.toml`."""

    id: str
    rule: str
    reason: str
    expires: datetime.date
    symbol: str = "*"
    row_index: int = 0


def load_and_check_waivers(
    waivers_text: str | None,
    *,
    as_of: datetime.date,
    waivers_raw: list[dict[str, Any]] | None = None,
    waiver_indices: Sequence[int] | None = None,
    layer_rules: Sequence[LayerRule] = (),
    layer_edges: frozenset[LayerKey] = frozenset(),
) -> tuple[list[Waiver], list[Finding]]:
    """Parses `.goodfence/waivers.toml` (or validates pre-parsed `waivers_raw`), enforces `expires`, and hard-fails expired entries."""
    findings: list[Finding] = []
    if waivers_raw is not None:
        entries: Any = waivers_raw
    else:
        if waivers_text is None:
            return [], []
        try:
            doc = load_toml(waivers_text)
        except Exception as exc:
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, WAIVERS_REL,
                    "valid TOML", str(exc), anchor=f"{WAIVERS_REL}\x00toml",
                )
            )
            return [], findings

        if not isinstance(doc, dict):
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, WAIVERS_REL,
                    "TOML table", "non-table root", anchor=f"{WAIVERS_REL}\x00root",
                )
            )
            return [], findings

        entries = doc.get("waiver", [])
        if not isinstance(entries, list):
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, "waiver",
                    "array of tables", type(entries).__name__, anchor=f"{WAIVERS_REL}\x00waiver",
                )
            )
            return [], findings

    layer_rows = {}
    if any(isinstance(row, dict) and str(row.get("rule", "")).strip() in LAYER_ALL_RULE_IDS for row in entries):
        coverage, errors = parse_layer_waivers(layer_rules, layer_edges, entries)
        for error in errors:
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, "layer waiver",
                    "valid exact layer waiver", error, anchor=error,
                )
            )
        if not errors:
            layer_rows = {pos: expiry for _, expiry, pos in coverage.values()}

    active: list[Waiver] = []
    for pos, row in enumerate(entries):
        idx = (
            waiver_indices[pos]
            if (waivers_raw is not None and waiver_indices is not None and pos < len(waiver_indices))
            else pos
        )
        if not isinstance(row, dict):
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, f"waiver[{idx}]",
                    "table", type(row).__name__, anchor=f"{idx}\x00",
                )
            )
            continue
        wid = row.get("id")
        rule = row.get("rule")
        reason = row.get("reason")
        exp_raw = row.get("expires")
        sym = row.get("symbol", "*")
        wid_s = wid.strip() if isinstance(wid, str) else ""
        if not all(isinstance(v, str) and v.strip() for v in (wid, rule, reason, exp_raw, sym)):
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, f"waiver[{idx}]",
                    "non-empty strings id, rule, reason, expires", "missing or invalid field",
                    anchor=f"{idx}\x00{wid_s}",
                )
            )
            continue
        if rule.strip() in LAYER_ALL_RULE_IDS:
            if pos not in layer_rows:
                continue
            exp_date = layer_rows[pos]
        else:
            try:
                exp_date = datetime.date.fromisoformat(exp_raw.strip())
            except ValueError:
                findings.append(
                    Finding(
                        "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, wid,
                        "YYYY-MM-DD", exp_raw, anchor=f"{idx}\x00{wid_s}",
                    )
                )
                continue

        if rule.strip() in NON_WAIVABLE_RULES:
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, wid,
                    "waivable rule", rule.strip(), "rule is non-waivable",
                    anchor=f"{idx}\x00{wid_s}",
                )
            )
            continue

        if exp_date < as_of:
            findings.append(
                Finding(
                    "HARD FAIL", "goodfence-waiver-expired", WAIVERS_REL, 1, wid,
                    f">= {as_of.isoformat()}", exp_date.isoformat(),
                    f"expired waiver for rule `{rule.strip()}`: re-tighten or renew",
                    anchor=f"{idx}\x00{wid_s}",
                )
            )
            continue

        active.append(
            Waiver(
                id=wid.strip(),
                rule=rule.strip(),
                reason=reason.strip(),
                expires=exp_date,
                symbol=sym.strip(),
                row_index=idx,
            )
        )

    return active, findings


def apply_waivers_tracked(
    raw_findings: list[Finding],
    active_waivers: list[Waiver],
    *,
    layer_rules: Sequence[LayerRule] = (),
    layer_edges: frozenset[LayerKey] = frozenset(),
    as_of: datetime.date | None = None,
) -> tuple[list[Finding], list[str], set[str]]:
    """Filters waivable findings covered by an active, non-expired waiver and returns used waiver IDs."""
    remaining: list[Finding] = []
    notes: list[str] = []
    used_ids: set[str] = set()
    exact = {}
    if layer_rules and any(w.rule in LAYER_ALL_RULE_IDS for w in active_waivers):
        coverage, errors = parse_layer_waivers(layer_rules, layer_edges, active_waivers)
        today = as_of or utc_today()
        if not errors:
            exact = {
                (active_waivers[pos].rule, key.canonical_json()): active_waivers[pos]
                for key, (_, expiry, pos) in coverage.items()
                if expiry >= today
            }
    for f in raw_findings:
        if f.rule in NON_WAIVABLE_RULES or f.severity != "HARD FAIL":
            remaining.append(f)
            continue
        if f.rule in LAYER_ALL_RULE_IDS:
            matched = exact.get((f.rule, f.symbol))
        else:
            matched = next(
                (w for w in active_waivers if w.rule == f.rule and (w.symbol == "*" or w.symbol == f.symbol)),
                None,
            )
        if matched is not None:
            used_ids.add(matched.id)
            notes.append(
                f"[WAIVED] {f.rule} ({f.symbol}) by waiver `{matched.id}` (expires {matched.expires.isoformat()})"
            )
        else:
            remaining.append(f)
    return remaining, notes, used_ids
