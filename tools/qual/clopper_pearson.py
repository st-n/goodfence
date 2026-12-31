#!/usr/bin/env python3
"""Exact one-sided Clopper-Pearson binomial confidence bounds (pure stdlib).

Computes exact Clopper-Pearson bounds via the regularized incomplete beta
function (DLMF 8.17.22 / modified Lentz continued fraction) and monotone
bisection, with exact closed forms at boundary counts ``k == 0`` and ``k == n``.
Zero third-party dependencies.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Any

# Pre-registered §11.1 pass limits (label, k_limit, n_min, description).
KILLBAR_LIMITS: tuple[tuple[str, int, int, str], ...] = (
    ("K1", 3, 1200, "Gutted kinds FP commits (<= 3 / >= 1200)"),
    ("K2a", 2, 200, "Oracle-changed non-real findings (<= 2 / 200)"),
    ("K2b", 2, 150, "Refactor-only/strengthening FP commits (<= 2 / >= 150)"),
    ("K5", 6, 300, "Seeded in-grammar mutation misses (<= 6 / 300)"),
    ("K7_fp", 2, 400, "CI reach mixed-change FP commits (<= 2 / >= 400)"),
    ("K7_miss", 1, 60, "CI reach seeded narrowing misses (<= 1 / 60)"),
    ("K8", 2, 200, "Shadow-file policy-mixed FP commits per filename (<= 2 / >= 200)"),
    ("K12", 0, 10000, "GF0171 Windows workstation spurious failures (0 / 10000)"),
)

_FPMIN = 1e-300
_CF_EPS = 1e-15
_CF_MAX_ITER = 400
_BISECT_MAX_ITER = 120


def _validate_counts(k: int, n: int) -> None:
    if isinstance(k, bool) or not isinstance(k, int):
        raise ValueError(f"k must be an int, got {k!r}")
    if isinstance(n, bool) or not isinstance(n, int):
        raise ValueError(f"n must be an int, got {n!r}")
    if n <= 0:
        raise ValueError(f"n must be positive, got {n}")
    if k < 0 or k > n:
        raise ValueError(f"k must satisfy 0 <= k <= n ({n}), got {k}")


def _validate_confidence(confidence: float) -> float:
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise ValueError(f"confidence must be a real number, got {confidence!r}")
    conf = float(confidence)
    if not math.isfinite(conf) or not (0.0 < conf < 1.0):
        raise ValueError(f"confidence must be strictly between 0 and 1, got {confidence!r}")
    return conf


def _betacf(a: float, b: float, x: float) -> float:
    """Evaluate the continued fraction for I_x(a, b) via modified Lentz's method."""
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < _FPMIN:
        d = _FPMIN
    d = 1.0 / d
    h = d
    for m in range(1, _CF_MAX_ITER + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < _FPMIN:
            d = _FPMIN
        c = 1.0 + aa / c
        if abs(c) < _FPMIN:
            c = _FPMIN
        d = 1.0 / d
        h *= d * c

        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < _FPMIN:
            d = _FPMIN
        c = 1.0 + aa / c
        if abs(c) < _FPMIN:
            c = _FPMIN
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) <= _CF_EPS:
            return h
    raise RuntimeError(f"incomplete beta continued fraction failed to converge for a={a}, b={b}, x={x}")


def regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    """Return the regularized incomplete beta function I_x(a, b) for a > 0, b > 0, 0 <= x <= 1."""
    if not (math.isfinite(a) and a > 0.0 and math.isfinite(b) and b > 0.0):
        raise ValueError(f"a and b must be finite and positive, got a={a!r}, b={b!r}")
    if not (math.isfinite(x) and 0.0 <= x <= 1.0):
        raise ValueError(f"x must be in [0, 1], got {x!r}")
    if x == 0.0:
        return 0.0
    if x == 1.0:
        return 1.0
    log_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log1p(-x)
    )
    bt = math.exp(log_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        val = bt * _betacf(a, b, x) / a
    else:
        val = 1.0 - bt * _betacf(b, a, 1.0 - x) / b
    return min(1.0, max(0.0, val))


def binomial_cdf(k: int, n: int, p: float) -> float:
    """Return P(Binomial(n, p) <= k) using the regularized incomplete beta identity."""
    _validate_counts(k, n)
    if isinstance(p, bool) or not isinstance(p, (int, float)):
        raise ValueError(f"p must be a real number, got {p!r}")
    prob = float(p)
    if not (math.isfinite(prob) and 0.0 <= prob <= 1.0):
        raise ValueError(f"p must be in [0, 1], got {p!r}")
    if k == n or prob == 0.0:
        return 1.0
    if prob == 1.0:
        return 0.0
    return regularized_incomplete_beta(float(n - k), float(k + 1), 1.0 - prob)


def clopper_pearson_upper(k: int, n: int, confidence: float = 0.95) -> float:
    """Exact one-sided Clopper-Pearson upper bound at the given confidence level.

    Finds ``p_u`` such that ``P(Binomial(n, p_u) <= k) = 1 - confidence``.
    """
    _validate_counts(k, n)
    conf = _validate_confidence(confidence)
    if k == n:
        return 1.0
    alpha = 1.0 - conf
    if k == 0:
        return min(1.0, max(0.0, -math.expm1(math.log(alpha) / n)))

    lo = k / n
    hi = 1.0
    for _ in range(_BISECT_MAX_ITER):
        mid = 0.5 * (lo + hi)
        if mid == lo or mid == hi or (hi - lo) <= 1e-14 * max(hi, _FPMIN):
            return mid
        if binomial_cdf(k, n, mid) > alpha:
            lo = mid
        else:
            hi = mid
    raise RuntimeError(f"upper bound bisection failed to converge for k={k}, n={n}, confidence={conf}")


def clopper_pearson_lower(k: int, n: int, confidence: float = 0.95) -> float:
    """Exact one-sided Clopper-Pearson lower bound at the given confidence level.

    Finds ``p_l`` such that ``P(Binomial(n, p_l) >= k) = 1 - confidence``.
    """
    _validate_counts(k, n)
    conf = _validate_confidence(confidence)
    if k == 0:
        return 0.0
    return 1.0 - clopper_pearson_upper(n - k, n, confidence=conf)


def clopper_pearson_bounds(k: int, n: int, confidence: float = 0.95) -> dict[str, float | int]:
    """Return point estimate and one-sided lower/upper Clopper-Pearson bounds."""
    _validate_counts(k, n)
    conf = _validate_confidence(confidence)
    return {
        "k": k,
        "n": n,
        "confidence": conf,
        "point": k / n,
        "lower_one_sided": clopper_pearson_lower(k, n, confidence=conf),
        "upper_one_sided": clopper_pearson_upper(k, n, confidence=conf),
    }


def killbar_summary(confidence: float = 0.95) -> list[dict[str, Any]]:
    """Compute exact one-sided upper bounds at every pre-registered §11.1 pass limit."""
    rows: list[dict[str, Any]] = []
    for gate, k, n, desc in KILLBAR_LIMITS:
        upper = clopper_pearson_upper(k, n, confidence=confidence)
        rows.append({
            "gate": gate,
            "k": k,
            "n": n,
            "confidence": confidence,
            "point": k / n,
            "upper_one_sided": upper,
            "upper_percent": upper * 100.0,
            "description": desc,
        })
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exact one-sided Clopper-Pearson binomial confidence bound calculator (stdlib-only)."
    )
    parser.add_argument("--k", type=int, help="Observed event count (0 <= k <= n)")
    parser.add_argument("--n", type=int, help="Total trial count (n >= 1)")
    parser.add_argument("--confidence", type=float, default=0.95, help="One-sided confidence level (default: 0.95)")
    parser.add_argument("--side", choices=("upper", "lower", "both"), default="both", help="Which bound(s) to emit")
    parser.add_argument("--json", action="store_true", help="Emit canonical JSON output")
    parser.add_argument("--check-killbar", action="store_true", help="Print §11.1 kill-bar one-sided bounds")
    args = parser.parse_args(argv)

    try:
        if args.check_killbar:
            if args.k is not None or args.n is not None:
                parser.error("--check-killbar cannot be combined with --k or --n")
            rows = killbar_summary(confidence=args.confidence)
            if args.json:
                print(json.dumps(rows, sort_keys=True, indent=2))
            else:
                for row in rows:
                    print(
                        f"{row['gate']:<8} {row['k']:>2}/{row['n']:<5} "
                        f"point={row['point'] * 100:6.3f}%  "
                        f"upper_{int(round(args.confidence * 100))}={row['upper_percent']:6.3f}%  "
                        f"{row['description']}"
                    )
            return 0

        if args.k is None or args.n is None:
            parser.error("specify both --k and --n, or pass --check-killbar")
        result = clopper_pearson_bounds(args.k, args.n, confidence=args.confidence)
        if args.side == "upper":
            payload: dict[str, Any] = {
                "k": result["k"], "n": result["n"], "confidence": result["confidence"],
                "point": result["point"], "upper_one_sided": result["upper_one_sided"],
            }
        elif args.side == "lower":
            payload = {
                "k": result["k"], "n": result["n"], "confidence": result["confidence"],
                "point": result["point"], "lower_one_sided": result["lower_one_sided"],
            }
        else:
            payload = result

        if args.json:
            print(json.dumps(payload, sort_keys=True))
        elif args.side == "upper":
            print(f"{payload['upper_one_sided']:.10f}")
        elif args.side == "lower":
            print(f"{payload['lower_one_sided']:.10f}")
        else:
            print(
                f"k={payload['k']} n={payload['n']} conf={payload['confidence']} "
                f"point={payload['point']:.6f} "
                f"lower={payload['lower_one_sided']:.10f} "
                f"upper={payload['upper_one_sided']:.10f}"
            )
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
