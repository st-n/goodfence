"""Per-package lint-suppression ratchet (`goodfence-suppression-grown`)."""

from __future__ import annotations

from typing import Any

from goodfence.model import Finding

BASELINE_REL = ".goodfence/baseline.toml"


def evaluate_suppressions(
    head_counts: dict[str, int],
    head_bl_supps: dict[str, Any],
    *,
    base_bl_supps: dict[str, Any] | None = None,
) -> list[Finding]:
    """HARD FAILS whenever any package's lint suppression count exceeds its baseline ceiling."""
    findings: list[Finding] = []
    bb = base_bl_supps or {}

    if base_bl_supps is not None:
        for pkg in sorted(bb):
            if pkg in head_counts and pkg not in head_bl_supps:
                findings.append(
                    Finding(
                        "HARD FAIL",
                        "goodfence-baseline-invalid",
                        BASELINE_REL,
                        1,
                        f"suppressions.{pkg}",
                        f"<= {bb[pkg]} (in base)",
                        "dropped from head baseline",
                        anchor=f"{pkg}\x00dropped",
                    )
                )

    for pkg, count in sorted(head_counts.items()):
        hcap = head_bl_supps.get(pkg)
        bcap = bb.get(pkg)
        h_ok = isinstance(hcap, int) and not isinstance(hcap, bool)
        b_ok = isinstance(bcap, int) and not isinstance(bcap, bool)
        if h_ok and b_ok:
            cap = min(hcap, bcap)
        elif h_ok:
            cap = hcap
        elif b_ok:
            cap = bcap
        else:
            cap = 0
        if count > cap:
            findings.append(
                Finding(
                    "HARD FAIL",
                    "goodfence-suppression-grown",
                    BASELINE_REL,
                    1,
                    f"suppressions.{pkg}",
                    f"<= {cap}",
                    str(count),
                    "lint suppression count increased above baseline ceiling",
                    anchor=f"{pkg}\x00cap",
                )
            )

    return findings
