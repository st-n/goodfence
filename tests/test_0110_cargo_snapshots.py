"""Snapshot preflight, body custody and the S2 integration boundary."""

from dataclasses import replace
import json
import os

import pytest

from goodfence import git_io, source_io
from goodfence import lockfile_snapshot as snapshots
from goodfence.lockfile_cargo import MAX_LOCKFILE_BYTES, CargoInputError, cargo_input_finding
from goodfence.lockfile_config import CargoLockPolicy, diff_cargo_policy
from goodfence.lockfile_snapshot import compare_cargo_pair, read_cargo_pairs
from tests._kit import git_commit_all, git_init_and_commit, git_run, git_stage_blob
from tests.test_0110_cargo import HEADER, package

PATH = "Cargo.lock"
NESTED = "vendor/dep/Cargo.lock"
VALID = HEADER + package()
ACTIVE = CargoLockPolicy(enabled=True)
PREFIX = "goodfence-lockfile-"


def read(repo, base, candidate=None, path=PATH):
    pair, = read_cargo_pairs(repo, base, candidate, (path,))
    return pair


def anchors(pair):
    return [json.loads(f.anchor)[2:] for f in pair.findings]


def forbidden(*args, **kwargs):
    pytest.fail("unexpected content access")


def test_disabled_no_probes(tmp_path, monkeypatch):
    monkeypatch.setattr(git_io, "list_tree_entries_with_dirs_raw", forbidden)
    monkeypatch.setattr(git_io, "list_worktree_paths_raw", forbidden)
    monkeypatch.setattr(snapshots, "parse_cargo_lock", forbidden)
    assert not list(read_cargo_pairs(tmp_path, "HEAD", None, ()))


@pytest.mark.parametrize("worktree", [True, False])
@pytest.mark.parametrize("text,suffix", [
    (VALID, None), ("malformed", "malformed"), ("version = 3", "unsupported-version"),
    (HEADER + package(deps=["absent"]), "malformed"),
])
def test_equal_still_validated_once(tmp_path, monkeypatch, worktree, text, suffix):
    base = git_init_and_commit(tmp_path, {PATH: text})
    candidate = None if worktree else git_commit_all_after_note(tmp_path)
    calls = []
    reads = []
    parse = snapshots.parse_cargo_lock
    batch = git_io.read_blobs_batch

    def observe(data):
        calls.append(data)
        return parse(data)

    def fetch(repo, oids, **limits):
        reads.extend(oids)
        assert limits["max_bytes"] == MAX_LOCKFILE_BYTES
        return batch(repo, oids, **limits)

    monkeypatch.setattr(snapshots, "parse_cargo_lock", observe)
    monkeypatch.setattr(snapshots, "compare_cargo_locks", forbidden)
    monkeypatch.setattr(git_io, "read_blobs_batch", fetch)
    pair = read(tmp_path, base, candidate)
    if not worktree:
        assert pair.before is pair.after
    findings = compare_cargo_pair(pair, ACTIVE)
    assert calls == [text.encode()] and len(reads) == 1
    if suffix:
        assert [f.rule for f in findings] == [PREFIX + suffix] * 2
        assert [json.loads(f.anchor)[2] for f in findings] == ["base", "candidate"]
    else:
        assert not findings


def git_commit_all_after_note(repo):
    (repo / "note").write_text("unrelated")
    return git_commit_all(repo, "unchanged lockfile")


@pytest.mark.parametrize("worktree", [True, False])
def test_changed_inputs_and_retained_bounded_bytes(tmp_path, monkeypatch, worktree):
    base = git_init_and_commit(tmp_path, {PATH: VALID})
    changed = (HEADER + package(version="2.0.0")).encode()
    (tmp_path / PATH).write_bytes(changed)
    candidate = None if worktree else git_commit_all(tmp_path, "changed")
    if candidate:
        (tmp_path / PATH).unlink()
    parse = snapshots.parse_cargo_lock
    calls = []

    def counted(raw):
        calls.append(raw)
        return parse(raw)

    monkeypatch.setattr(snapshots, "parse_cargo_lock", counted)
    pair = read(tmp_path, base, candidate)
    assert pair.before == VALID.encode() and pair.after == changed
    failure, = compare_cargo_pair(pair, ACTIVE)
    assert failure.rule == PREFIX + "version-changed"
    assert calls == [VALID.encode(), changed]
    assert not compare_cargo_pair(pair, replace(ACTIVE, allow_version_change=True))


@pytest.mark.parametrize("worktree", [True, False])
def test_both_absent_and_rename(tmp_path, worktree):
    base = git_init_and_commit(tmp_path, {PATH: VALID})
    (tmp_path / PATH).rename(tmp_path / "renamed")
    candidate = None if worktree else git_commit_all(tmp_path, "move")
    pair = read(tmp_path, base, candidate)
    assert anchors(pair) == [["candidate", "missing"]]
    assert compare_cargo_pair(pair, ACTIVE) == pair.findings
    absent = read(tmp_path, base, candidate, NESTED)
    assert anchors(absent) == [["base", "missing"], ["candidate", "missing"]]
    assert "Synchronize" in absent.findings[0].detail


@pytest.mark.parametrize("worktree", [True, False])
@pytest.mark.parametrize("kind,reason", [
    ("leaf_link", "symlink"), ("parent_link", "symlink"), ("file", "ancestor"),
    ("directory", "directory"), ("case", "alias"), ("both", "alias"), ("ancestor", "alias"),
])
def test_exact_directory_aware_spelling(tmp_path, worktree, kind, reason):
    base = git_init_and_commit(tmp_path, {"keep": "file"})
    folder = tmp_path / "vendor/dep"
    folder.mkdir(parents=True)
    leaf = tmp_path / NESTED
    if kind == "leaf_link":
        leaf.symlink_to("../../keep")
    elif kind == "parent_link":
        folder.rmdir()
        folder.symlink_to("..")
    elif kind == "file":
        folder.rmdir()
        folder.write_text("ancestor")
    elif kind == "directory":
        leaf.mkdir()
        (leaf / "nested").write_text("file")
    elif kind == "ancestor":
        leaf.write_text(VALID)
        folder.rename(folder.with_name("DEP"))
    elif kind == "both":
        git_stage_blob(tmp_path, "vendor/dep/cargo.lock", VALID)
        git_stage_blob(tmp_path, NESTED, VALID)
        tree = None
        if not worktree:
            git_run(tmp_path, "commit", "-m", kind)
            tree = git_run(tmp_path, "rev-parse", "HEAD").stdout.strip()
        with pytest.raises(OSError, match="Git path collision"):
            read(tmp_path, base, tree, NESTED)
        return
    else:
        (folder / "cargo.lock").write_text(VALID)
    tree = None if worktree else git_commit_all(tmp_path, kind)
    pair = read(tmp_path, base, tree, NESTED)
    assert anchors(pair) == [["base", "missing"], ["candidate", "malformed", reason]]


@pytest.mark.parametrize("marker", ["vendor", NESTED])
def test_gitlink_in_index_and_tree(tmp_path, marker):
    base = git_init_and_commit(tmp_path, {"other": ""})
    git_run(tmp_path, "update-index", "--add", "--cacheinfo", "160000", base, marker)
    git_run(tmp_path, "commit", "-m", "gitlink")
    tree = git_run(tmp_path, "rev-parse", "HEAD^{tree}").stdout.strip()
    for candidate in (None, tree):
        pair = read(tmp_path, base, candidate, NESTED)
        assert anchors(pair)[1] == ["candidate", "malformed", "gitlink"]


@pytest.mark.parametrize("kind", ["hardlink", "nonregular"])
def test_nonregular_leaf_not_opened(tmp_path, monkeypatch, kind):
    base = git_init_and_commit(tmp_path, {"other": VALID})
    if kind == "hardlink":
        (tmp_path / PATH).hardlink_to(tmp_path / "other")
    else:
        os.mkfifo(tmp_path / PATH)
    monkeypatch.setattr(source_io, "read_layer_worktree_bytes", forbidden)
    assert anchors(read(tmp_path, base))[1] == ["candidate", "malformed", kind]


def test_ignored_and_executable(tmp_path):
    base = git_init_and_commit(tmp_path, {NESTED: VALID})
    (tmp_path / ".gitignore").write_text("vendor/\n")
    git_run(tmp_path, "rm", "--cached", NESTED)
    leaf = tmp_path / NESTED
    leaf.chmod(0o700)
    leaf.write_text(VALID + "# changed\n")
    pair = read(tmp_path, base, path=NESTED)
    assert pair.after == leaf.read_bytes()
    assert compare_cargo_pair(pair, ACTIVE) == ()
    git_run(tmp_path, "add", "-f", NESTED)
    tree = git_commit_all(tmp_path, "executable")
    assert read(tmp_path, base, tree, NESTED) == pair


def test_oversized_ignored_path_never_read(tmp_path, monkeypatch):
    base = git_init_and_commit(tmp_path, {".gitignore": "vendor/\n"})
    leaf = tmp_path / NESTED
    leaf.parent.mkdir(parents=True)
    with leaf.open("wb") as stream:
        stream.truncate(129 * 1024**2)
    for name in ("git_added_lines_by_file", "_read_source", "read_blobs_batch"):
        monkeypatch.setattr(git_io, name, forbidden)
    monkeypatch.setattr(source_io, "read_layer_worktree_bytes", forbidden)
    pair = read(tmp_path, base, path=NESTED)
    assert anchors(pair) == [["base", "missing"], ["candidate", "limit", "bytes"]]


def test_exact_and_over_git_blob_bound(tmp_path, monkeypatch):
    base = git_init_and_commit(tmp_path, {PATH: (VALID + "#").ljust(MAX_LOCKFILE_BYTES, "x")})
    assert len(read(tmp_path, base, base).before) == MAX_LOCKFILE_BYTES
    with (tmp_path / PATH).open("ab") as stream:
        stream.write(b"x")
    tree = git_commit_all(tmp_path, "oversized")
    monkeypatch.setattr(git_io, "read_blobs_batch", forbidden)
    assert anchors(read(tmp_path, tree, tree)) == [
        ["base", "limit", "bytes"], ["candidate", "limit", "bytes"],
    ]


@pytest.mark.parametrize("worktree", [True, False])
def test_aggregate_per_side_and_repeated_blob_charging(tmp_path, monkeypatch, worktree):
    paths = tuple(f"d{i:02}/Cargo.lock" for i in range(32))
    base = git_init_and_commit(tmp_path, dict.fromkeys(paths, VALID))
    for path in paths:
        (tmp_path / path).write_text(VALID + "\n")
    candidate = None if worktree else git_commit_all(tmp_path, "grow")
    monkeypatch.setattr(snapshots, "MAX_LOCKFILE_TOTAL_BYTES", len(VALID) * 16)
    pairs = list(read_cargo_pairs(tmp_path, base, candidate, paths[::-1]))
    assert [pair.path for pair in pairs] == list(paths)
    assert not any(pair.findings for pair in pairs[:15])
    assert anchors(pairs[15]) == [["candidate", "limit", "total-bytes"]]
    assert anchors(pairs[16]) == [["base", "limit", "total-bytes"], ["candidate", "limit", "total-bytes"]]


def test_all_metadata_before_first_body(tmp_path, monkeypatch):
    paths = (NESTED, PATH)
    base = git_init_and_commit(tmp_path, {PATH: VALID, NESTED: VALID + "# different"})
    real = git_io.cat_file_batch_check
    metadata = []

    def checked(repo, oids):
        metadata.append(oids)
        return real(repo, oids)

    monkeypatch.setattr(git_io, "cat_file_batch_check", checked)
    pairs = list(read_cargo_pairs(tmp_path, base, base, paths))
    assert len(metadata[0]) == 2 and len(pairs) == 2


@pytest.mark.parametrize("action", ["materialize", "remove", "rewrite", "parent", "alias", "mode"])
def test_verify_checkpoint(tmp_path, action):
    base = git_init_and_commit(tmp_path, {NESTED: VALID})
    leaf = tmp_path / NESTED
    if action == "materialize":
        leaf.unlink()
    with source_io.track_worktree_reads(defer_layer_listing=True) as seen:
        pair = read(tmp_path, base, path=NESTED)
        source_io.verify_worktree_reads(seen)
        if action == "materialize":
            assert anchors(pair) == [["candidate", "missing"]]
            leaf.write_text(VALID)
        elif action == "remove":
            leaf.unlink()
        elif action == "rewrite":
            leaf.write_text(VALID + "#")
        elif action == "alias":
            (leaf.parent / "CARGO.LOCK").write_text(VALID)
        elif action == "mode":
            leaf.chmod(0o700)
        else:
            old = leaf.parent.with_name("old")
            leaf.parent.rename(old)
            leaf.parent.mkdir()
            (old / PATH).rename(leaf)
        with pytest.raises(ValueError):
            source_io.verify_worktree_reads(seen)


def test_changed_between_stat_and_open(tmp_path, monkeypatch):
    base = git_init_and_commit(tmp_path, {PATH: VALID})
    real = source_io.read_layer_worktree_bytes

    def swap(*args, **kwargs):
        assert kwargs["expected_signature"] == source_io.file_signature((tmp_path / PATH).stat())
        (tmp_path / "other").write_text(VALID)
        (tmp_path / "other").replace(tmp_path / PATH)
        return real(*args, **kwargs)

    monkeypatch.setattr(source_io, "read_layer_worktree_bytes", swap)
    with source_io.track_worktree_reads(defer_layer_listing=True), pytest.raises(OSError, match="changed"):
        read(tmp_path, base)


@pytest.mark.parametrize("operation", [
    "list_tree_entries_with_dirs_raw", "cat_file_batch_check", "read_blobs_batch", "list_worktree_paths_raw",
])
def test_infrastructure_is_fatal(tmp_path, monkeypatch, operation):
    base = git_init_and_commit(tmp_path, {PATH: VALID})
    monkeypatch.setattr(git_io, operation, lambda *args, **kwargs: ({}, "fatal evidence failure"))
    with pytest.raises(OSError, match="fatal evidence"):
        read(tmp_path, base)


def test_non_git_has_no_synthetic_base(tmp_path):
    (tmp_path / PATH).write_text(VALID)
    with pytest.raises(OSError):
        read(tmp_path, "0" * 40)


@pytest.mark.parametrize("rule,reason,tail", [
    ("malformed", "profile", ["malformed", "profile"]),
    ("unsupported-version", "version", ["version"]),
    ("missing", "missing", ["missing"]),
    ("limit", "bytes", ["limit", "bytes"]),
])
def test_input_anchors(rule, reason, tail):
    finding = cargo_input_finding(PATH, "candidate", CargoInputError(rule, reason))
    assert finding.anchor == json.dumps(["cargo/1", PATH, "candidate", *tail], separators=(",", ":"))
    assert finding.rule == PREFIX + rule and finding.line == 1 and finding.severity == "HARD FAIL"


def test_protected_tip_evidence_is_independent_of_candidate_diff(tmp_path):
    # S3 selects these authorities. S2 must keep the two inputs independent.
    merge_base = git_init_and_commit(tmp_path, {"note": "base"})
    candidate = merge_policy = CargoLockPolicy()
    assert diff_cargo_policy(merge_policy, candidate) == ((), ())
    (tmp_path / PATH).write_text(VALID)
    pair, = read_cargo_pairs(tmp_path, merge_base, None, ACTIVE.paths)
    assert anchors(pair) == [["base", "missing"]]
    assert diff_cargo_policy(ACTIVE, candidate)[0] == ("config.lockfiles.cargo.enabled disabled",)


def test_retirement_evidence_distinguishes_unchanged_from_deletion(tmp_path):
    base = git_init_and_commit(tmp_path, {PATH: "invalid"})
    policy_only = git_commit_all_after_note(tmp_path)
    (tmp_path / PATH).unlink()
    deleted = git_commit_all(tmp_path, "removed")
    unchanged = read(tmp_path, base, policy_only)
    assert unchanged.before == unchanged.after == b"invalid"
    assert compare_cargo_pair(unchanged, ACTIVE)[0].rule == PREFIX + "malformed"
    assert anchors(read(tmp_path, base, deleted)) == [["candidate", "missing"]]


def test_remaining_finding_budget(tmp_path):
    base = git_init_and_commit(tmp_path, {"other": ""})
    pair = read(tmp_path, base, base)
    limited, = compare_cargo_pair(pair, ACTIVE, max_findings=1)
    assert json.loads(limited.anchor) == ["cargo/1", PATH, "comparison", "limit", "findings"]
    changed = snapshots.CargoPair(PATH, VALID.encode(), (VALID + package("b")).encode(), ())
    assert compare_cargo_pair(changed, ACTIVE, max_findings=0) == (limited,)
