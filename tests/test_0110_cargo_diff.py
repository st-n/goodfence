"""Cargo correspondence, independent permissions and canonical findings."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
import random

import pytest

from goodfence.lockfile_cargo import CARGO_RULES, compare_cargo_locks
from goodfence.lockfile_config import CargoLockPolicy
from tests.test_0110_cargo import GIT, REG, SHA, SPARSE, graph, package

PATH = "tést/Cargo.lock"
BASE = CargoLockPolicy(enabled=True)
RULES = {
    "N": ("package-added", "allow_new_packages"),
    "V": ("version-changed", "allow_version_change"),
    "S": ("source-changed", "allow_source_change"),
    "K": ("checksum-changed", "allow_checksum_change"),
    "E": ("dep-added", "allow_dep_edge_add"),
}
PREFIX = "goodfence-lockfile-"
A = ("a", "1.0.0", None)
B = ("b", "1.0.0", None)
OTHER = "b" * 64


def compact(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def check(old, new, expected):
    """Check every dimension alone and with all other restrictions lifted."""
    before = graph(*old)
    after = graph(*new)

    def run(granted):
        fields = {RULES[key][1]: True for key in granted}
        result = compare_cargo_locks(PATH, before, after, replace(BASE, **fields))
        required = Counter(PREFIX + RULES[key][0] for key in expected if key not in granted)
        assert Counter(f.rule for f in result) == required
        return result

    findings = run("")
    for f in findings:
        assert f.severity == "HARD FAIL" and f.file == PATH and f.line == 1
        assert f.rule in CARGO_RULES and len(f.to_dict()) == 8
        assert f.anchor.isascii() and compact(json.loads(f.anchor)) == f.anchor
        assert json.loads(f.anchor)[:2] == ["cargo/1", PATH]
        assert "anchor" not in f.to_dict() and "://" not in str(f.to_dict())
    for permission in RULES:
        run(permission)
        run(set(RULES) - {permission})
    assert not run(set(expected))
    return findings


@pytest.mark.parametrize("left,right", [
    ("1.0.0", "2.0.0"), ("2.0.0", "1.0.0"), ("1.0.0-alpha.1", "1.0.0-alpha.2"),
    ("0.0.1+01", "0.0.1+02"), ("1.0.0+meta", "1.0.0"),
])
def test_replacements(left, right):
    old = ("a", left, REG)
    new = ("a", right, REG)
    finding, = check([package(*old, SHA)], [package(*new, OTHER)], "V")
    assert finding.anchor == compact(["cargo/1", PATH, "package", "B", "version", old, new])
    assert "registry:" + sha256(REG.encode()).hexdigest()[:12] in finding.symbol


@pytest.mark.parametrize("left,right", [(None, SHA), (SHA, OTHER), (SHA, None)])
def test_stable_checksum(left, right):
    finding, = check([package(checksum=left)], [package(checksum=right)], "K")
    assert finding.anchor == compact(["cargo/1", PATH, "package", "A", "checksum", A])


@pytest.mark.parametrize("source,version,old_hash,new_hash,expected", [
    (REG, "1.0.0", None, None, ""), (REG, "1.0.0", SHA, SHA, ""),
    (REG, "1.1.0", SHA, OTHER, "V"), (REG, "1.1.0", SHA, None, "VK"),
    (REG, "1.1.0", None, SHA, "V"), (None, "1.0.0", SHA, None, "SK"),
    (SPARSE, "1.0.0", SHA, OTHER, "S"), (GIT + "#" + SHA, "1.0.0", SHA, SHA, "S"),
    (GIT + "#" + SHA, "1.0.0", SHA, None, "SK"), (None, "2.0.0", SHA, None, "VSK"),
    (SPARSE, "2.0.0", SHA, OTHER, "VS"),
])
def test_independent_loss(source, version, old_hash, new_hash, expected):
    old = ("a", "1.0.0", REG)
    new = ("a", version, source)
    findings = check([package(*old, old_hash)], [package(*new, new_hash)], expected)
    for finding, dimension in zip(findings, expected):
        action = {"S": "source", "V": "version", "K": "checksum"}[dimension]
        assert finding.anchor == compact(["cargo/1", PATH, "package", "B", action, old, new])


def test_authorized_bump_does_not_grant_checksum_permission():
    old = [package(source=REG, checksum=SHA), package("b", source=REG, checksum=SHA)]
    new = [package("a", "2.0.0", REG, OTHER), package("b", source=REG, checksum=OTHER)]
    check(old, new, "VK")
    policy = replace(BASE, allow_version_change=True)
    stable, = compare_cargo_locks(PATH, graph(*old), graph(*new), policy)
    assert stable.rule == PREFIX + "checksum-changed" and stable.symbol.startswith("b@1.0.0")


def test_git_revision_and_path_source():
    parent = package("b", deps=[f"a 1.0.0 ({GIT})"])
    old = package(source=GIT + "#" + SHA)
    new = package(source=GIT + "#" + OTHER)
    finding, = check([old, parent], [new, parent], "S")
    assert "git:" in finding.symbol and SHA not in str(finding.to_dict())
    check([package()], [new], "S")


@pytest.mark.parametrize("prior,key,expected", [
    ([A], B, "N"),
    ([A], ("a", "2.0.0", None), "NV"),
    ([A], ("a", "1.0.0", REG), "NS"),
    ([A], ("a", "2.0.0", REG), "NVS"),
    ([A, ("a", "2.0.0", REG)], ("a", "1.0.0", REG), "NVS"),
])
def test_coexisting_identities(prior, key, expected):
    old = [package(*k) for k in prior]
    new = old + [package(*key, SHA)]
    findings = check(old, new, expected)
    actions = {"N": "add", "V": "version", "S": "source"}
    assert [f.anchor for f in findings] == [
        compact(["cargo/1", PATH, "package", "C", actions[d], key]) for d in expected
    ]
    check(new, old, "")


def test_addition_compares_original_including_replaced_versions():
    old = [package("a", "1.0.0", REG)]
    new = [package("a", "1.0.1", REG), package("a", "2.0.0", REG)]
    check(old, new, "VNV")


def test_catalog_independence():
    root = package()
    patch = package("b", unused=True)
    for prior in [[root], [root, package("b")]]:
        added, = check(prior, [root, patch], "N")
        assert added.anchor == compact(["cargo/1", PATH, "patch.unused", "C", "add", B])
    check([root, patch], [root, package("b")], "N")
    check([root, patch], [root, package("b", checksum=SHA, unused=True)], "K")
    check([root, patch], [root, package("b", "1.0.1", REG, SHA, unused=True)], "VS")


def test_multiversion_tracks_and_edge_credit_in_both_endpoints():
    old = []
    new = []
    for i in range(32):
        name = f"lib{i}"
        old_versions = ["0.0.4+x", "0.0.5-beta", "0.1.1", "0.2.1", "1.0.0", "2.0.0"]
        new_versions = ["0.0.4+y", "0.0.5", "0.1.9", "0.2.2", "1.2.0", "3.0.0"]
        for rows, versions in [(old, old_versions), (new, new_versions)]:
            for version in versions:
                rows.append(package(name, version, REG))
            deps = [f"{name} {v}" for v in versions]
            rows.append(package(f"parent{i}", versions[2], deps=deps))
    check(old, list(reversed(new)), "V" * (32 * 7))


def test_same_version_pairs_across_multiple_sources():
    old = [package("a", v, REG) for v in ["1.0.0", "2.0.0"]]
    new = [package("a", v, SPARSE) for v in ["2.0.0", "1.0.0"]]
    check(old, new, "SS")


@pytest.mark.parametrize("loss", [True, False])
def test_cross_swap_group_cardinality_and_digest(loss):
    old = [("a", "1.0.0", REG), ("a", "2.0.0", SPARSE)]
    new = [("a", "1.0.0", SPARSE), ("a", "2.0.0", REG)]
    previous = [package(*key, SHA) for key in old]
    current = [package(*key, None if loss else OTHER) for key in new]
    findings = check(previous, current, "NNVSK" if loss else "NNVS")
    digest = sha256(compact(["package", "a", old, new]).encode("ascii")).hexdigest()
    prefix = ["cargo/1", PATH, "package", "D"]
    expected = [compact([*prefix, "add", digest, key]) for key in new]
    actions = ["version", "source"] + (["checksum"] if loss else [])
    expected.extend(compact([*prefix, action, digest]) for action in actions)
    assert [f.anchor for f in findings] == expected
    for f in findings:
        assert digest[:12] in f.detail and "2 old" in f.detail and "2 new" in f.detail
    rng = random.Random(1234)
    for _ in range(12):
        rng.shuffle(previous)
        rng.shuffle(current)
        assert compare_cargo_locks(PATH, graph(*previous), graph(*current), BASE) == findings


@pytest.mark.parametrize("reverse", [False, True])
def test_one_competing_key_invalidates_whole_residual_group(reverse):
    old = [package("a", "1.0.0", REG), package("a", "3.0.0", REG)]
    new = [package("a", "1.0.0", SPARSE), package("a", "3.0.1", REG)]
    if reverse:
        old, new = new, old
    check(old, new, "NNVS")


@pytest.mark.parametrize("retained,expected", [(True, "NNV"), (False, "NNVK")])
def test_ambiguous_loss_allows_removals(retained, expected):
    old = [package("a", f"1.0.{i}", REG, SHA if i < 2 else None) for i in range(3)]
    new = [package("a", "1.0.3", REG, OTHER if retained else None), package("a", "1.0.4", REG)]
    check(old, new, expected)


def test_ambiguous_credit_and_stable_siblings():
    old = [package("a", f"1.0.{i}", REG) for i in [0, 1]]
    new = [package("a", f"1.0.{i}", REG) for i in [2, 3]]
    stable = package("a", "2.0.0", REG)
    old.extend([stable, package("b", deps=["a 1.0.0", "a 2.0.0"])])
    new.extend([stable, package("b", deps=["a 1.0.2", "a 2.0.0"])])
    check(old, new, "NNVE")


def test_parent_aware_explicit_edges():
    no_edges = [package(), package("b"), package("c")]
    outgoing = [package(deps=["b"]), package("b"), package("c")]
    moved = [package(), package("b"), package("c", deps=["b"])]
    f, = check(no_edges, outgoing, "E")
    assert f.anchor == compact(["cargo/1", PATH, "E", A, B])
    check(outgoing, moved, "E")
    check(no_edges[1:], outgoing, "NE")
    check(outgoing, no_edges, "")
    check(outgoing, outgoing[1:], "")


def test_switch_retained_version_and_qualification_only():
    versions = [package("b", source=REG), package("b", "2.0.0", REG)]
    old = [package(deps=["b 1.0.0"]), *versions]
    check(old, [package(deps=["b 2.0.0"]), *versions], "E")
    check(old, [package(deps=[f"b 1.0.0 ({REG})"]), *versions], "")
    old = [package(deps=["b", "c"]), package("b"), package("c")]
    check(old, ["# comment\n", package("c"), package(deps=["c", "b 1.0.0"]), package("b")], "")


def test_ambiguity_edge_without_predecessor():
    old = [package("a", "1.0.0", REG), package("a", "2.0.0", SPARSE)]
    new = [package("a", "1.0.0", SPARSE), package("a", "2.0.0", REG)]
    parent = package("parent", deps=["a 1.0.0"])
    check([*old, parent], [*new, parent], "NNVSE")


def test_overflow_includes_last_slot_and_stops():
    before = graph(package())
    records = [package("n" + str(i)) for i in range(4097)]
    exact = graph(package(), *records[:-1])
    after = graph(package(), *records)
    complete = compare_cargo_locks(PATH, before, exact, BASE)
    assert len(complete) == 4096 and all(f.rule == PREFIX + "package-added" for f in complete)
    for maximum in [1, 4, 4096, 4097]:
        findings = compare_cargo_locks(PATH, before, after, BASE, max_findings=maximum)
        assert len(findings) == min(maximum, 4096)
        assert findings[-1].rule == PREFIX + "limit"
        assert findings[-1].anchor == compact(["cargo/1", PATH, "comparison", "limit", "findings"])
        assert all(f.rule == PREFIX + "package-added" for f in findings[:-1])
