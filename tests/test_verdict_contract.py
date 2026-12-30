"""Shared verdict vectors. A copies field repeats the sole disclosure at the wire limit."""

import json
from pathlib import Path

import pytest

from goodfence import verdict_contract as contract

VECTORS = json.loads(
    (Path(__file__).parent / "parity/contract_vectors.json").read_text("utf-8"),
    parse_int=contract.parse_contract_int,
)


@pytest.mark.parametrize("anchor,expected", VECTORS["anchors"])
def test_anchor(anchor, expected):
    assert contract.anchor_without_ord(anchor) == expected


@pytest.mark.parametrize("row", VECTORS["semantic"])
def test_delta(row):
    if row[-1] is None:
        with pytest.raises(ValueError):
            contract.compute_semantic_delta(*row[:-1])
    else:
        assert contract.compute_semantic_delta(*row[:-1]) == row[-1]


@pytest.mark.parametrize("deltas,expected", VECTORS["digests"])
def test_digest(deltas, expected):
    assert contract.compute_disclose_digest(deltas) == expected


@pytest.mark.parametrize("key,value,valid", VECTORS["keys"])
def test_key(key, value, valid):
    assert contract.is_disclosed_key(key, value) is valid


@pytest.mark.parametrize("state,expected", VECTORS["resets"])
def test_reset(state, expected):
    if expected is None:
        with pytest.raises(ValueError):
            contract.preserve_disclosed_on_reset(state)
    else:
        assert contract.preserve_disclosed_on_reset(state) == expected


@pytest.mark.parametrize("case", VECTORS["verdicts"], ids=lambda case: case["name"])
def test_verdict(case):
    verdict = case["verdict"].copy()
    if "copies" in case:
        verdict["disclosures"] = verdict["disclosures"] * case["copies"]
    assert contract.validate_verdict(verdict) is case["valid"]
