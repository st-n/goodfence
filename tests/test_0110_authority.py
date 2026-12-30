"""Policy Authority v2 tests for Cargo.lock v4 governance (§6.1, §8.5, §9.1–§9.8, §14.2)."""

from __future__ import annotations

import datetime
from pathlib import Path

import pytest

from goodfence import cli, git_io, policy, policy_changes, policy_diff
from goodfence.baseline import BASELINE_REL, format_baseline_toml
from goodfence.config import CONFIG_REL, GoodfenceConfig, format_config, parse_config
from goodfence.lockfile_cargo import MAX_LOCKFILE_BYTES, MAX_LOCKFILE_FINDINGS
from goodfence.lockfile_config import CargoLockPolicy, diff_cargo_policy
from goodfence.policy_changes import CargoPlan, evaluate_cargo, plan_cargo
from tests._kit import git_commit_all, git_init_and_commit, git_run

TODAY = datetime.date(2026, 12, 13)
REG = "registry+https://github.com/rust-lang/crates.io-index"
CHK_A = "a" * 64
CHK_B = "b" * 64
CHK_C = "c" * 64


def _lock(pkgs: list[tuple[str, str, str | None, str | None, tuple[str, ...]]]) -> str:
    lines = ["version = 4", ""]
    for name, ver, src, chk, deps in pkgs:
        lines.extend(["[[package]]", f'name = "{name}"', f'version = "{ver}"'])
        if src is not None:
            lines.append(f'source = "{src}"')
        if chk is not None:
            lines.append(f'checksum = "{chk}"')
        if deps:
            lines.append("dependencies = [")
            for dep in deps:
                lines.append(f'  "{dep}",')
            lines.append("]")
        lines.append("")
    return "\n".join(lines)


LOCK_V1 = _lock([
    ("app", "0.1.0", None, None, ("dep 1.0.0",)),
    ("dep", "1.0.0", REG, CHK_A, ()),
    ("stable", "1.0.0", REG, CHK_C, ()),
])
LOCK_V2 = _lock([
    ("app", "0.1.0", None, None, ("dep 1.1.0",)),
    ("dep", "1.1.0", REG, CHK_B, ()),
    ("stable", "1.0.0", REG, CHK_C, ()),
])
LOCK_V2_BAD_STABLE_CHK = _lock([
    ("app", "0.1.0", None, None, ("dep 1.1.0",)),
    ("dep", "1.1.0", REG, CHK_B, ()),
    ("stable", "1.0.0", REG, CHK_B, ()),
])
LOCK_ADD_EDGE = _lock([
    ("app", "0.1.0", None, None, ("dep 1.0.0", "stable 1.0.0")),
    ("dep", "1.0.0", REG, CHK_A, ()),
    ("stable", "1.0.0", REG, CHK_C, ()),
])


def _init_repo(
    root: Path,
    *,
    mode: str = "team",
    target: str | None = "main",
    cargo: CargoLockPolicy = CargoLockPolicy(),
    extra: dict[str, str] | None = None,
    include_policy: bool = True,
    lock_text: str | None = LOCK_V1,
) -> str:
    files: dict[str, str] = {"src/app.py": "def run():\n    return 1\n"}
    if lock_text is not None:
        files["Cargo.lock"] = lock_text
    if include_policy:
        files[CONFIG_REL] = format_config(target=target, mode=mode, cargo_lock=cargo)
        files[BASELINE_REL] = format_baseline_toml([], {}, {})
    if extra:
        files.update(extra)
    return git_init_and_commit(root, files)


def _check(root: Path, *, ci: bool = True, target: str | None = "main") -> policy.PolicyCheckOutcome:
    return policy.evaluate_policy_check(root, None, target_ref=target, ci_mode=ci, as_of=TODAY)


def test_config_roundtrip_and_strict_lockfiles_validation():
    default_txt = format_config()
    assert "[lockfiles" not in default_txt
    cfg, err = parse_config(default_txt)
    assert err is None and cfg is not None and cfg.cargo_lock == CargoLockPolicy()

    custom = CargoLockPolicy(
        enabled=True,
        paths=("Cargo.lock", "tools/Cargo.lock"),
        allow_version_change=True,
    )
    rendered = format_config(mode="team", target="origin/main", cargo_lock=custom)
    assert "[lockfiles.cargo]" in rendered
    parsed, err = parse_config(rendered)
    assert err is None and parsed is not None and parsed.cargo_lock == custom
    assert format_config(mode="team", target="origin/main", cargo_lock=parsed.cargo_lock) == rendered

    for bad_block in (
        "[lockfiles.npm]\nenabled = true\n",
        "[lockfiles.cargo]\nallow_version_bump = true\n",
        "[lockfiles.cargo]\nallow_version_downgrade = true\n",
        "[lockfiles.cargo]\nenabled = 1\n",
        'lockfiles = "cargo"\n',
        '[lockfiles.cargo]\npaths = ["Cargo.toml"]\n',
    ):
        bad_cfg, bad_err = parse_config(default_txt + "\n" + bad_block)
        assert bad_cfg is None and bad_err is not None


@pytest.mark.parametrize("ci", [True, False])
def test_c95_activation_requires_owner_review_and_rejects_mixed(tmp_path, ci):
    _init_repo(tmp_path, cargo=CargoLockPolicy(enabled=False))
    git_run(tmp_path, "checkout", "-b", "topic")
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=True)),
        encoding="utf-8",
    )
    if ci:
        git_commit_all(tmp_path, "activate cargo monitoring")
    out = _check(tmp_path, ci=ci)
    assert out.fatal_error is None
    assert not out.findings
    assert any(
        "[OWNER REVIEW REQUIRED]" in n and "config.lockfiles.cargo.enabled enabled" in n
        for n in out.notices
    )

    # Mixing activation with an ordinary code change must fail with goodfence-policy-mixed.
    (tmp_path / "src/app.py").write_text("def run():\n    return 2\n", encoding="utf-8")
    if ci:
        git_commit_all(tmp_path, "mixed activation")
    mixed = _check(tmp_path, ci=ci)
    assert mixed.fatal_error is None
    assert any(
        f.rule == "goodfence-policy-mixed" and "config.lockfiles.cargo.enabled enabled" in f.actual
        for f in mixed.findings
    )


def test_c93_c94_dormant_permission_and_path_changes_are_loosenings(tmp_path):
    base_cargo = CargoLockPolicy(enabled=False, paths=("Cargo.lock",), allow_version_change=False)
    _init_repo(tmp_path, cargo=base_cargo)
    git_run(tmp_path, "checkout", "-b", "topic")
    dormant_changed = CargoLockPolicy(
        enabled=False,
        paths=("tools/Cargo.lock",),
        allow_version_change=True,
    )
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=dormant_changed),
        encoding="utf-8",
    )
    (tmp_path / "src/app.py").write_text("def run():\n    return 3\n", encoding="utf-8")
    git_commit_all(tmp_path, "dormant cargo loosening with code")
    out = _check(tmp_path, ci=True)
    actuals = {f.actual for f in out.findings if f.rule == "goodfence-policy-mixed"}
    assert "config.lockfiles.cargo.paths removed `Cargo.lock`" in actuals
    assert "config.lockfiles.cargo.paths added `tools/Cargo.lock`" in actuals
    assert "config.lockfiles.cargo.allow_version_change enabled" in actuals

    # Path reordering alone is a no-op.
    p_a = CargoLockPolicy(enabled=True, paths=("Cargo.lock", "tools/Cargo.lock"))
    p_b = CargoLockPolicy(enabled=True, paths=("Cargo.lock", "tools/Cargo.lock"))
    assert diff_cargo_policy(p_a, p_b) == ((), ())


def test_c96_c97_stale_branch_uses_protected_tip_without_false_mixed(tmp_path):
    _init_repo(tmp_path, cargo=CargoLockPolicy(enabled=False))
    git_run(tmp_path, "checkout", "-b", "stale-topic")
    (tmp_path / "src/app.py").write_text("def run():\n    return 42\n", encoding="utf-8")
    git_commit_all(tmp_path, "topic edit before target adopted cargo")

    # Protected main adopts Cargo monitoring after branch divergence.
    git_run(tmp_path, "checkout", "main")
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=True)),
        encoding="utf-8",
    )
    git_commit_all(tmp_path, "main adopts cargo monitoring")

    # Local check on stale-topic: no false goodfence-policy-mixed, and Cargo.lock is still checked.
    git_run(tmp_path, "checkout", "stale-topic")
    clean = _check(tmp_path, ci=False)
    assert clean.fatal_error is None
    assert not clean.findings

    # Unauthorized Cargo.lock change on stale-topic is caught under protected target-tip authority.
    (tmp_path / "Cargo.lock").write_text(LOCK_ADD_EDGE, encoding="utf-8")
    caught = _check(tmp_path, ci=False)
    assert caught.fatal_error is None
    assert [f.rule for f in caught.findings] == ["goodfence-lockfile-dep-added"]
    assert not any(f.rule == "goodfence-policy-mixed" for f in caught.findings)

    # C97: target newly monitors tools/Cargo.lock absent from merge-base B -> base missing + sync guidance.
    (tmp_path / "Cargo.lock").write_text(LOCK_V1, encoding="utf-8")
    git_run(tmp_path, "checkout", "main")
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools/Cargo.lock").write_text(LOCK_V1, encoding="utf-8")
    (tmp_path / CONFIG_REL).write_text(
        format_config(
            target="main",
            mode="team",
            cargo_lock=CargoLockPolicy(enabled=True, paths=("Cargo.lock", "tools/Cargo.lock")),
        ),
        encoding="utf-8",
    )
    git_commit_all(tmp_path, "main adds tools/Cargo.lock")
    git_run(tmp_path, "checkout", "stale-topic")
    missing_base = _check(tmp_path, ci=False)
    assert missing_base.fatal_error is None
    base_hits = [
        f for f in missing_base.findings
        if f.rule == "goodfence-lockfile-missing" and f.file == "tools/Cargo.lock" and "base" in f.actual
    ]
    assert base_hits
    assert "Synchronize" in base_hits[0].detail


def test_c85_c86_proposed_grant_blocked_and_tightening_immediate(tmp_path):
    # Authorized version update (V=true, K=false) passes with changed valid checksum (C85).
    v_only = CargoLockPolicy(enabled=True, allow_version_change=True, allow_checksum_change=False)
    _init_repo(tmp_path, cargo=v_only)
    git_run(tmp_path, "checkout", "-b", "bump")
    (tmp_path / "Cargo.lock").write_text(LOCK_V2, encoding="utf-8")
    git_commit_all(tmp_path, "authorized dep bump")
    ok = _check(tmp_path, ci=True)
    assert ok.fatal_error is None and not ok.findings

    # C86: stable-key checksum mutation still fails even with V=true.
    (tmp_path / "Cargo.lock").write_text(LOCK_V2_BAD_STABLE_CHK, encoding="utf-8")
    git_commit_all(tmp_path, "mutated stable checksum")
    bad_chk = _check(tmp_path, ci=True)
    assert [f.rule for f in bad_chk.findings] == ["goodfence-lockfile-checksum-changed"]

    # Proposed tightening (V: true -> false) applies immediately in the same change.
    git_run(tmp_path, "checkout", "-b", "tighten", "main")
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=True)),
        encoding="utf-8",
    )
    (tmp_path / "Cargo.lock").write_text(LOCK_V2, encoding="utf-8")
    git_commit_all(tmp_path, "tighten and bump")
    tightened = _check(tmp_path, ci=True)
    assert [f.rule for f in tightened.findings] == ["goodfence-lockfile-version-changed"]

    # Proposed grant (V: false -> true) cannot authorize simultaneous bump (Case A + Cargo fail).
    git_run(tmp_path, "checkout", "main")
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=True)),
        encoding="utf-8",
    )
    git_commit_all(tmp_path, "lock down V")
    git_run(tmp_path, "checkout", "-b", "self-grant")
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=v_only),
        encoding="utf-8",
    )
    (tmp_path / "Cargo.lock").write_text(LOCK_V2, encoding="utf-8")
    git_commit_all(tmp_path, "self-grant V and bump")
    self_grant = _check(tmp_path, ci=True)
    rules = {f.rule for f in self_grant.findings}
    assert {"goodfence-policy-mixed", "goodfence-lockfile-version-changed"} <= rules


def test_c105_c106_retirement_and_malformed_proposed_config(tmp_path):
    # Target monitors a malformed Cargo.lock so we test policy-only invalid-input retirement (C105).
    _init_repo(tmp_path, cargo=CargoLockPolicy(enabled=True), lock_text="version = 3\n[[package]]\n")
    git_run(tmp_path, "checkout", "-b", "retire-ok")
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=False)),
        encoding="utf-8",
    )
    git_commit_all(tmp_path, "policy-only retirement")
    retired = _check(tmp_path, ci=True)
    assert retired.fatal_error is None
    assert not retired.findings
    assert any("config.lockfiles.cargo.enabled disabled" in n for n in retired.notices)

    # C106: simultaneous retirement + deletion must fail with both mixed and missing.
    git_run(tmp_path, "checkout", "-b", "retire-delete", "main")
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=False)),
        encoding="utf-8",
    )
    (tmp_path / "Cargo.lock").unlink()
    git_commit_all(tmp_path, "retire and delete")
    both = _check(tmp_path, ci=True)
    rules = {f.rule for f in both.findings}
    assert {"goodfence-policy-mixed", "goodfence-lockfile-missing"} <= rules

    # Malformed proposed config never authorizes retirement; protected Cargo still fails.
    git_run(tmp_path, "checkout", "-b", "bad-cfg", "main")
    (tmp_path / CONFIG_REL).write_text("schema = 1\n[lockfiles.cargo]\nunknown_key = true\n", encoding="utf-8")
    git_commit_all(tmp_path, "malformed proposed config")
    bad = _check(tmp_path, ci=True)
    bad_rules = {f.rule for f in bad.findings}
    assert "goodfence-baseline-invalid" in bad_rules
    assert "goodfence-lockfile-unsupported-version" in bad_rules


def test_c100_oversized_lockfile_excluded_from_generic_reads(tmp_path, monkeypatch):
    _init_repo(tmp_path, cargo=CargoLockPolicy(enabled=True))
    git_run(tmp_path, "checkout", "-b", "huge")
    # Write a lockfile exceeding MAX_LOCKFILE_BYTES (4 MiB) — simulates >128 MiB limit path.
    oversized = LOCK_V1 + ("#" * (MAX_LOCKFILE_BYTES + 1024)) + "\n"
    (tmp_path / "Cargo.lock").write_text(oversized, encoding="utf-8")
    git_commit_all(tmp_path, "oversized lockfile")

    # Generic diff/body loaders must NOT be called at all when Cargo input preflight fails!
    def forbid_generic(*args, **kwargs):
        raise AssertionError("generic patch or body reader must not run on rejected oversized lockfile")

    monkeypatch.setattr(policy, "git_added_lines_by_file", forbid_generic)
    monkeypatch.setattr(policy, "_load_head_sources_for_diff", forbid_generic)
    for ci in (True, False):
        out = _check(tmp_path, ci=ci)
        assert out.fatal_error is None
        assert [f.rule for f in out.findings] == ["goodfence-lockfile-limit"]
        assert out.findings[0].actual == "candidate limit"


def test_valid_changed_lockfile_excluded_from_generic_patch_and_catches_bare_cr(tmp_path, monkeypatch):
    v_only = CargoLockPolicy(enabled=True, allow_version_change=True)
    _init_repo(tmp_path, cargo=v_only)
    git_run(tmp_path, "checkout", "-b", "changed")
    (tmp_path / "Cargo.lock").write_text(LOCK_V2, encoding="utf-8")
    (tmp_path / "src/app.py").write_text("def run():\n    return 9\n", encoding="utf-8")
    git_commit_all(tmp_path, "authorized lock change and code change")

    seen_excludes: list[frozenset[str]] = []
    real_added = policy.git_added_lines_by_file
    real_load = policy._load_head_sources_for_diff

    def wrap_added(*args, **kwargs):
        seen_excludes.append(kwargs.get("exclude_paths", frozenset()))
        added, err = real_added(*args, **kwargs)
        assert "Cargo.lock" not in added
        return added, err

    def wrap_load(*args, **kwargs):
        seen_excludes.append(kwargs.get("exclude_paths", frozenset()))
        sources, err = real_load(*args, **kwargs)
        assert "Cargo.lock" not in sources
        return sources, err

    monkeypatch.setattr(policy, "git_added_lines_by_file", wrap_added)
    monkeypatch.setattr(policy, "_load_head_sources_for_diff", wrap_load)
    out = _check(tmp_path, ci=True)
    assert out.fatal_error is None and not out.findings
    assert seen_excludes == [frozenset({"Cargo.lock"}), frozenset({"Cargo.lock"})]

    # Bare CR inside changed monitored Cargo.lock (valid comment bytes or invalid -> still caught without reopening).
    cr_lock = LOCK_V2.replace("version = 4\n", "version = 4 # note\r\n", 1)
    bare_cr_lock = LOCK_V2 + "# bare\rcomment\n"
    assert cr_lock != bare_cr_lock
    (tmp_path / "Cargo.lock").write_bytes(bare_cr_lock.encode("utf-8"))
    git_commit_all(tmp_path, "bare cr in lockfile")
    out_cr = _check(tmp_path, ci=True)
    assert out_cr.fatal_error is None
    assert any(f.rule in ("goodfence-bare-cr", "goodfence-lockfile-malformed") for f in out_cr.findings)


@pytest.mark.parametrize("ci", [True, False])
def test_bootstrap_cargo_activation_and_rejection(tmp_path, ci):
    _init_repo(tmp_path, include_policy=False)
    git_run(tmp_path, "checkout", "-b", "boot-ok")
    assert cli.cmd_init(tmp_path, "auto") == 0
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=True)),
        encoding="utf-8",
    )
    if ci:
        git_commit_all(tmp_path, "policy-only cargo bootstrap")
    ok = _check(tmp_path, ci=ci)
    assert ok.fatal_error is None and not ok.findings
    assert any(n.startswith("[BOOTSTRAP]") for n in ok.notices)
    assert any(
        "[OWNER REVIEW REQUIRED]" in n and "config.lockfiles.cargo.enabled enabled" in n
        for n in ok.notices
    )

    # Simultaneous Cargo.lock modification during bootstrap (even with allow_version_change=true) is rejected!
    (tmp_path / CONFIG_REL).write_text(
        format_config(
            target="main",
            mode="team",
            cargo_lock=CargoLockPolicy(enabled=True, allow_version_change=True),
        ),
        encoding="utf-8",
    )
    (tmp_path / "Cargo.lock").write_text(LOCK_V2, encoding="utf-8")
    if ci:
        git_commit_all(tmp_path, "bootstrap with modified lockfile")
    bad = _check(tmp_path, ci=ci)
    assert bad.fatal_error is None
    rules = {f.rule for f in bad.findings}
    assert {"goodfence-policy-mixed", "goodfence-lockfile-version-changed"} <= rules
    assert not any(n.startswith("[BOOTSTRAP]") for n in bad.notices)


def test_local_team_unverified_target_and_mode_flip_refusal(tmp_path):
    # Unverified worktree-only target cannot establish enabled team Cargo authority.
    _init_repo(tmp_path, include_policy=False)
    git_run(tmp_path, "checkout", "-b", "topic")
    (tmp_path / ".goodfence").mkdir()
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=True)),
        encoding="utf-8",
    )
    (tmp_path / BASELINE_REL).write_text(format_baseline_toml([], {}, {}), encoding="utf-8")
    unanchored = _check(tmp_path, ci=False, target=None)
    assert unanchored.fatal_error is not None
    assert "independently anchored target" in unanchored.fatal_error

    # Candidate flipping mode="local" cannot erase committed team Cargo authority.
    repo2 = tmp_path / "team_repo"
    _init_repo(repo2, mode="team", target="main", cargo=CargoLockPolicy(enabled=True))
    git_run(repo2, "checkout", "-b", "flip")
    (repo2 / CONFIG_REL).write_text(
        format_config(target="main", mode="local", cargo_lock=CargoLockPolicy(enabled=False)),
        encoding="utf-8",
    )
    (repo2 / "Cargo.lock").write_text(LOCK_ADD_EDGE, encoding="utf-8")
    flipped = _check(repo2, ci=False, target="main")
    rules = {f.rule for f in flipped.findings}
    assert {"goodfence-policy-mixed", "goodfence-lockfile-dep-added"} <= rules


def test_genuine_local_only_mode_pin_authority_and_c98_c99(tmp_path, monkeypatch):
    local_cargo = CargoLockPolicy(enabled=True, allow_version_change=True)
    _init_repo(tmp_path, mode="local", target="main", cargo=local_cargo)
    assert policy.write_local_policy_pin(tmp_path) is not None
    git_run(tmp_path, "checkout", "-b", "work")

    # Verified pin honors pinned local Cargo permissions (V=true passes bump, E=false rejects edge).
    (tmp_path / "Cargo.lock").write_text(LOCK_V2, encoding="utf-8")
    ok = _check(tmp_path, ci=False)
    assert ok.fatal_error is None and not ok.findings

    (tmp_path / "Cargo.lock").write_text(LOCK_ADD_EDGE, encoding="utf-8")
    edge_fail = _check(tmp_path, ci=False)
    assert [f.rule for f in edge_fail.findings] == ["goodfence-lockfile-dep-added"]

    # Drifted pin cannot authorize new Cargo permissions!
    (tmp_path / CONFIG_REL).write_text(
        format_config(
            target="main",
            mode="local",
            cargo_lock=CargoLockPolicy(enabled=True, allow_dep_edge_add=True),
        ),
        encoding="utf-8",
    )
    drifted = _check(tmp_path, ci=False)
    drifted_rules = {f.rule for f in drifted.findings}
    assert {"goodfence-policy-drift", "goodfence-lockfile-dep-added"} <= drifted_rules

    # C98: monitored ignored worktree lockfile is still inspected directly.
    ign_repo = tmp_path / "ignored"
    _init_repo(
        ign_repo,
        mode="local",
        target="main",
        cargo=CargoLockPolicy(enabled=True),
    )
    (ign_repo / ".gitignore").write_text("Cargo.lock\n", encoding="utf-8")
    git_run(ign_repo, "rm", "--cached", "Cargo.lock")
    git_commit_all(ign_repo, "ignore cargo lock after initial commit")
    git_run(ign_repo, "checkout", "-b", "ign-branch", "HEAD~1")
    (ign_repo / ".gitignore").write_text("Cargo.lock\n", encoding="utf-8")
    assert policy.write_local_policy_pin(ign_repo) is not None
    (ign_repo / "Cargo.lock").write_text(LOCK_ADD_EDGE, encoding="utf-8")
    ign_out = _check(ign_repo, ci=False, target="HEAD")
    assert [f.rule for f in ign_out.findings] == ["goodfence-lockfile-dep-added"]

    # C99: missing monitored worktree lockfile materializing during check fails verification (fatal exit 2).
    mat_repo = tmp_path / "materialize"
    _init_repo(mat_repo, mode="local", target="main", cargo=CargoLockPolicy(enabled=True), lock_text=None)
    assert policy.write_local_policy_pin(mat_repo) is not None
    real_verify = policy.verify_worktree_reads

    def mutate_before_verify(reads):
        (mat_repo / "Cargo.lock").write_text(LOCK_V1, encoding="utf-8")
        return real_verify(reads)

    monkeypatch.setattr(policy, "verify_worktree_reads", mutate_before_verify)
    mat_out = _check(mat_repo, ci=False)
    assert mat_out.fatal_error is not None
    assert "Cargo.lock" in mat_out.fatal_error


def test_c104_nongit_enabled_cargo_is_fatal_and_disabled_passes(tmp_path):
    (tmp_path / ".goodfence").mkdir()
    (tmp_path / BASELINE_REL).write_text(format_baseline_toml([], {}, {}), encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src/app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "Cargo.lock").write_text(LOCK_V1, encoding="utf-8")

    # Disabled Cargo in non-Git directory preserves ordinary checking.
    (tmp_path / CONFIG_REL).write_text(format_config(target=None, mode="local"), encoding="utf-8")
    ok = _check(tmp_path, ci=False, target=None)
    assert ok.fatal_error is None and not ok.findings

    # Enabled Cargo in non-Git directory exits 2 with exact fatal error.
    (tmp_path / CONFIG_REL).write_text(
        format_config(target=None, mode="local", cargo_lock=CargoLockPolicy(enabled=True)),
        encoding="utf-8",
    )
    fatal = _check(tmp_path, ci=False, target=None)
    assert fatal.fatal_error == "Cargo lockfile monitoring requires a Git comparison base."
    assert cli.main(["check", "--root", str(tmp_path)]) == 2


def test_c107_c109_equal_malformed_and_multipath_finding_overflow(tmp_path):
    # C107: equal malformed OIDs still fail validation.
    _init_repo(tmp_path, cargo=CargoLockPolicy(enabled=True), lock_text="version = 4\n")
    out = _check(tmp_path, ci=True)
    assert [f.rule for f in out.findings] == ["goodfence-lockfile-malformed", "goodfence-lockfile-malformed"]

    # C109: > MAX_LOCKFILE_FINDINGS across two paths reserves slot 4096 for limit(findings).
    ov_repo = tmp_path / "overflow"
    small_a = _lock([("root", "0.1.0", None, None, ())])
    big_a = _lock([("root", "0.1.0", None, None, ()), *((f"a{i}", "1.0.0", REG, CHK_A, ()) for i in range(2500))])
    big_b = _lock([("root", "0.1.0", None, None, ()), *((f"b{i}", "1.0.0", REG, CHK_A, ()) for i in range(2500))])
    base = git_init_and_commit(ov_repo, {"a/Cargo.lock": small_a, "b/Cargo.lock": small_a})
    (ov_repo / "a/Cargo.lock").write_text(big_a, encoding="utf-8")
    (ov_repo / "b/Cargo.lock").write_text(big_b, encoding="utf-8")
    head = git_commit_all(ov_repo, "add 5000 packages across two lockfiles")
    pol = CargoLockPolicy(enabled=True, paths=("a/Cargo.lock", "b/Cargo.lock"))
    plan = plan_cargo(protected=pol, proposed=pol, policy_only=False, retired_unchanged=frozenset())
    res = evaluate_cargo(ov_repo, base, head, plan)
    assert len(res.findings) == MAX_LOCKFILE_FINDINGS
    assert res.input_failed is True
    assert res.findings[-1].rule == "goodfence-lockfile-limit"
    assert res.findings[-1].actual == "comparison limit"
    assert all(f.rule == "goodfence-lockfile-package-added" for f in res.findings[:-1])


def test_local_retirement_proof_missing_and_unprovable_directory(tmp_path):
    # Local policy-only retirement of absent Cargo.lock succeeds via verified absence on both sides.
    _init_repo(tmp_path, cargo=CargoLockPolicy(enabled=True), lock_text=None)
    git_run(tmp_path, "checkout", "-b", "retire-missing")
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=False)),
        encoding="utf-8",
    )
    ok = _check(tmp_path, ci=False)
    assert ok.fatal_error is None and not ok.findings
    assert any("config.lockfiles.cargo.enabled disabled" in n for n in ok.notices)

    # Unprovable local directory at Cargo.lock retains Cargo finding and emits clean retirement guidance.
    dir_repo = tmp_path / "dir_retire"
    _init_repo(
        dir_repo,
        cargo=CargoLockPolicy(enabled=True),
        lock_text=None,
        extra={"Cargo.lock/child.txt": "inside dir\n"},
    )
    git_run(dir_repo, "checkout", "-b", "retire-dir")
    (dir_repo / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=False)),
        encoding="utf-8",
    )
    local_dir = _check(dir_repo, ci=False)
    assert local_dir.fatal_error is None
    assert any(f.rule == "goodfence-lockfile-malformed" for f in local_dir.findings)
    assert any("Clean local retirement proof unavailable" in n for n in local_dir.notices)

    # In CI, exact tree-entry identity proves the directory unchanged and permits policy-only retirement.
    git_commit_all(dir_repo, "retire dir in ci")
    ci_dir = _check(dir_repo, ci=True)
    assert ci_dir.fatal_error is None and not ci_dir.findings


def test_authority_mutant_kills(tmp_path, monkeypatch):
    # Mutant 1: treating Cargo activation as tightening instead of loosening must fail C95 / mixed test.
    _init_repo(tmp_path, cargo=CargoLockPolicy(enabled=False))
    git_run(tmp_path, "checkout", "-b", "act-mix")
    (tmp_path / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=True)),
        encoding="utf-8",
    )
    (tmp_path / "src/app.py").write_text("def run():\n    return 5\n", encoding="utf-8")
    git_commit_all(tmp_path, "mixed activation")
    assert any(f.rule == "goodfence-policy-mixed" for f in _check(tmp_path, ci=True).findings)
    with monkeypatch.context() as mp:
        mp.setattr(
            policy_diff,
            "diff_cargo_policy",
            lambda old, new: ((), ("config.lockfiles.cargo.enabled enabled",)) if new.enabled and not old.enabled else diff_cargo_policy(old, new),
        )
        assert not any(f.rule == "goodfence-policy-mixed" for f in _check(tmp_path, ci=True).findings)

    # Mutant 2: ignoring cargo_before on stale branch causes false goodfence-policy-mixed (C96).
    stale_repo = tmp_path / "stale_mutant"
    _init_repo(stale_repo, cargo=CargoLockPolicy(enabled=False))
    git_run(stale_repo, "checkout", "-b", "topic")
    (stale_repo / "src/app.py").write_text("def run():\n    return 6\n", encoding="utf-8")
    git_commit_all(stale_repo, "topic edit")
    git_run(stale_repo, "checkout", "main")
    (stale_repo / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=True)),
        encoding="utf-8",
    )
    git_commit_all(stale_repo, "main enables cargo")
    git_run(stale_repo, "checkout", "topic")
    assert not _check(stale_repo, ci=False).findings
    real_diff = policy_diff.diff_policies
    with monkeypatch.context() as mp:
        mp.setattr(
            policy,
            "diff_policies",
            lambda old, new, **kw: real_diff(old, new, **{**kw, "cargo_before": CargoLockPolicy(enabled=True)}),
        )
        assert any(f.rule == "goodfence-policy-mixed" for f in _check(stale_repo, ci=False).findings)

    # Mutant 3: skipping Cargo planning in _evaluate_bootstrap drops bootstrap Cargo violation.
    boot_repo = tmp_path / "boot_mutant"
    _init_repo(boot_repo, include_policy=False)
    git_run(boot_repo, "checkout", "-b", "boot")
    (boot_repo / ".goodfence").mkdir()
    (boot_repo / CONFIG_REL).write_text(
        format_config(target="main", mode="team", cargo_lock=CargoLockPolicy(enabled=True)),
        encoding="utf-8",
    )
    (boot_repo / BASELINE_REL).write_text(format_baseline_toml([], {}, {}), encoding="utf-8")
    (boot_repo / "Cargo.lock").write_text(LOCK_ADD_EDGE, encoding="utf-8")
    git_commit_all(boot_repo, "boot with added edge")
    assert any(f.rule == "goodfence-lockfile-dep-added" for f in _check(boot_repo, ci=True).findings)
    monkeypatch.setattr(
        policy_changes,
        "run_cargo_check",
        lambda *a, **kw: (policy_changes.CargoResult((), frozenset(), {}, False), None),
    )
    assert not any(f.rule == "goodfence-lockfile-dep-added" for f in _check(boot_repo, ci=True).findings)


def test_sc2_ci_lease_base_mismatch_e2e(tmp_path):
    """SC-2: End-to-end CI evaluation rejects a lease whose base != target_commit with base-mismatch."""
    repo = tmp_path / "repo"
    _init_repo(repo, cargo=CargoLockPolicy(enabled=False))
    git_run(repo, "checkout", "-b", "topic")
    (repo / "src/app.py").write_text("def run():\n    return 2\n", encoding="utf-8")
    git_commit_all(repo, "topic change")
    topic_head = git_run(repo, "rev-parse", "HEAD").stdout.strip()
    target_main = git_run(repo, "rev-parse", "main").stdout.strip()
    assert topic_head != target_main

    ext = tmp_path / "leases"
    ext.mkdir(mode=0o700)
    ext.chmod(0o700)
    lease = ext / "wrong_base.toml"
    lease.write_text(f'schema = 1\nbase = "{topic_head}"\nallow_globs = ["src/**"]\n', encoding="utf-8")
    lease.chmod(0o600)

    out = policy.evaluate_policy_check(
        repo, None, target_ref="main", ci_mode=True, as_of=TODAY, lease_path=str(lease),
    )
    assert out.fatal_error is None
    invalid = [f for f in out.findings if f.rule == "goodfence-lease-invalid"]
    assert len(invalid) == 1
    assert invalid[0].actual == "base-mismatch"


def test_sc5_cargo_findings_limit_early_stop_skips_later_lockfiles(tmp_path, monkeypatch):
    """SC-5: Once lockfile #1 hits MAX_LOCKFILE_FINDINGS (`comparison limit`), later lockfiles are not compared."""
    from goodfence.lockfile_cargo import CargoInputError, cargo_input_finding
    from goodfence.lockfile_snapshot import CargoPair

    plan = policy_changes.CargoPlan(
        paths=("a/Cargo.lock", "b/Cargo.lock"),
        permissions={
            "a/Cargo.lock": CargoLockPolicy(enabled=True),
            "b/Cargo.lock": CargoLockPolicy(enabled=True),
        },
        retired=frozenset(),
        exclusions=frozenset({"a/Cargo.lock", "b/Cargo.lock"}),
    )
    pairs = (
        CargoPair("a/Cargo.lock", b"before", b"after", ()),
        CargoPair("b/Cargo.lock", b"before", b"after", ()),
    )
    compared: list[str] = []

    def fake_compare(pair, perms, *, max_findings=MAX_LOCKFILE_FINDINGS):
        compared.append(pair.path)
        return (cargo_input_finding(pair.path, "comparison", CargoInputError("limit", "findings")),)

    monkeypatch.setattr(policy_changes, "read_cargo_pairs", lambda *a, **kw: pairs)
    monkeypatch.setattr(policy_changes, "compare_cargo_pair", fake_compare)
    res = policy_changes.evaluate_cargo(tmp_path, "a" * 40, None, plan)
    assert res.input_failed is True
    assert compared == ["a/Cargo.lock"]
    assert res.findings[0].rule == "goodfence-lockfile-limit"
    assert res.findings[0].actual == "comparison limit"
