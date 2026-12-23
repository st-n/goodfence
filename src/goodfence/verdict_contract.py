"""Shared verdict, semantic identity and private disclosure-state contracts."""

from __future__ import annotations

from collections.abc import Iterable
from hashlib import sha256
import json
import re

from goodfence.waivers import NON_WAIVABLE_RULES

DISCLOSE_RULES = ("goodfence-test-oracle-changed", "goodfence-ci-reach-narrowed")
MAX_DISCLOSURES = 32
MAX_DISCLOSED_KEYS = 16
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_KEY = re.compile(r"disclosed:[0-9a-f]{64}")
_FIELDS = {"rule", "kind", "path", "test", "delta"}
_DISCLOSURE_FIELDS = {"disclosures", "disclosures_truncated", "disclose_digest"}


def anchor_without_ord(anchor: str) -> str:
    """Remove only a final NUL-delimited ASCII ordinal."""
    prefix, sep, tail = anchor.rpartition("\0")
    return prefix if sep and tail.isascii() and tail.isdecimal() else anchor


def _digest(text: str) -> str:
    return "sha256:" + sha256(text.encode("utf-8")).hexdigest()


def parse_contract_int(token: str) -> int | float:
    """Use as json.loads(parse_int=...) to preserve negative zero as serde_json does."""
    return -0.0 if token == "-0" else int(token)


def _check_semantic(value: object) -> None:
    # Decimal literals are typed strings. Raw integers must round-trip through serde_json.
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("semantic object keys must be strings")
            _check_semantic(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_semantic(item)
    elif isinstance(value, float) or (isinstance(value, int) and not -(2**63) <= value < 2**64):
        raise ValueError("invalid semantic number")


def _canonical(sem: object) -> str:
    _check_semantic(sem)
    return json.dumps(sem, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def compute_semantic_delta(rule: str, path: str, test: str, kind: str,
                           sem_target: object, sem_cand: object, multiplicity: int) -> str:
    if not _uint(multiplicity):
        raise ValueError("invalid multiplicity")
    fields = (rule, path, test, kind, _canonical(sem_target), _canonical(sem_cand), str(multiplicity))
    return _digest("\0".join(fields))


def compute_disclose_digest(deltas: Iterable[str]) -> str:
    ordered = sorted(deltas)
    return _digest("\n".join(ordered)) if ordered else ""


def _record(row: object) -> bool:
    return (isinstance(row, dict) and row.keys() - {"witness"} == _FIELDS
            and all(isinstance(row[k], str) and row[k].strip() for k in _FIELDS)
            and row["rule"] in DISCLOSE_RULES and _DIGEST.fullmatch(row["delta"]) is not None
            and (row.get("witness") is None or isinstance(row["witness"], str)))


def _disclosures(data: dict) -> bool:
    schema = data.get("schema", 1)  # Existing checker output has no schema field.
    if type(schema) is not int or schema not in (1, 2):
        return False
    if schema == 1:
        return _DISCLOSURE_FIELDS.isdisjoint(data)
    rows = data.get("disclosures")
    truncated = data.get("disclosures_truncated")
    digest = data.get("disclose_digest")
    if (not isinstance(rows, list) or len(rows) > MAX_DISCLOSURES or not all(map(_record, rows))
            or type(truncated) is not bool or not isinstance(digest, str)):
        return False
    if truncated:
        return len(rows) == MAX_DISCLOSURES and _DIGEST.fullmatch(digest) is not None
    return digest == compute_disclose_digest(row["delta"] for row in rows)


def _uint(value: object) -> bool:
    return type(value) is int and 0 <= value < 2**64


def _non_waivable(rule: str) -> bool:
    # Match native authority's short IDs and reserved rule families too.
    key = rule.removeprefix("goodfence-")
    return (key.startswith(("policy-", "lease-", "lockfile-", "variant-"))
            or key == "layer-integrity" or "goodfence-" + key in NON_WAIVABLE_RULES)


def validate_verdict(data: object) -> bool:
    """Validate a full-check verdict after strict JSON decoding rejects duplicate keys and nonfinite numbers."""
    if (not isinstance(data, dict) or "error" in data or data.get("mode") not in ("local", "team")
            or not isinstance(data.get("findings"), list) or not _disclosures(data)):
        return False
    disclosed = {(row["rule"], row["path"]) for row in data.get("disclosures", [])}
    hard = 0
    for f in data["findings"]:
        if (not isinstance(f, dict) or len(f) != 8 or f.get("severity") not in ("WARN", "HARD FAIL")
                or not _uint(f.get("line")) or not f["line"]
                or any(not isinstance(f.get(k), str) for k in ("rule", "file", "symbol", "expected", "actual", "detail"))
                or not f["rule"].strip() or not f["file"].strip()):
            return False
        rule = f["rule"]
        if f["severity"] == "HARD FAIL":
            hard += 1
        elif rule in DISCLOSE_RULES:
            # The matching record may be outside the transmitted prefix.
            if not data.get("disclosures_truncated") and (rule, f["file"]) not in disclosed:
                return False
        elif _non_waivable(rule):
            return False
    counts = {"hard_fail": hard, "warn": len(data["findings"]) - hard}
    return data.get("ok") is (hard == 0) and all(
        k not in data or (_uint(data[k]) and data[k] == n) for k, n in counts.items()
    )


def is_disclosed_key(key: str, value: object) -> bool:
    return isinstance(key, str) and _KEY.fullmatch(key) is not None and _uint(value) and value > 0


def preserve_disclosed_on_reset(state: object) -> dict[str, int]:
    """Raise ValueError for invalid state. Evict the lowest (sequence, key) first."""
    if not isinstance(state, dict):
        raise ValueError("invalid session state")
    disclosed = []
    total = 0
    for key, value in state.items():
        if key == "impact" and isinstance(value, list) and len(value) == 2 and all(isinstance(v, str) for v in value):
            continue
        if not _uint(value) or value == 0:
            raise ValueError("invalid session counter")
        if isinstance(key, str) and key.startswith("block:"):
            total += value
        elif is_disclosed_key(key, value):
            disclosed.append((value, key))
        elif key != "total_blocks":
            raise ValueError("unknown session key")
    if total != state.get("total_blocks", 0):
        raise ValueError("inconsistent session counters")
    return {key: seq for seq, key in sorted(disclosed)[-MAX_DISCLOSED_KEYS:]}
