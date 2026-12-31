"""Cross-feature integration, non-waivability, output custody, SARIF/JSON/hook and mutant tests (§10, §14.3–§14.4)."""

from __future__ import annotations

import datetime
import errno
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from goodfence import cli, cli_full, lease_git, policy, policy_changes, sarif
from goodfence.agent import hook, safeio
from goodfence.baseline import BASELINE_REL, WAIVERS_REL, format_baseline_toml
from goodfence.config import CONFIG_REL, format_config
from goodfence.lease import LEASE_RULES
from goodfence.lockfile_cargo import CARGO_RULES
from goodfence.lockfile_config import CargoLockPolicy
from goodfence.model import LayerRule
from goodfence.waivers import NON_WAIVABLE_RULES, load_and_check_waivers
from tests._kit import git_commit_all, git_init_and_commit, git_run, git_stage_blob

TODAY = datetime.date(2026, 12, 13)
REG = "registry+https://github.com/rust-lang/crates.io-index"
CHK_A = "a" * 64
CHK_B = "b" * 64
LOCK_V1 = (
    'version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["dep 1.0.0"]\n\n'
    f'[[package]]\nname = "dep"\nversion = "1.0.0"\nsource = "{REG}"\nchecksum = "{CHK_A}"\n\n'
    f'[[package]]\nname = "other"\nversion = "1.0.0"\nsource = "{REG}"\nchecksum = "{CHK_B}"\n'
)
LOCK_V2 = LOCK_V1.replace('"dep 1.0.0"', '"dep 1.1.0"').replace('version = "1.0.0"\nsource = "' + REG + '"\nchecksum = "' + CHK_A + '"', 'version = "1.1.0"\nsource = "' + REG + '"\nchecksum = "' + CHK_B + '"')
LOCK_EDGE = LOCK_V1.replace('["dep 1.0.0"]', '["dep 1.0.0", "other 1.0.0"]')
ALL_NEW_RULES = LEASE_RULES | CARGO_RULES


def _ext_dir(tmp_path: Path, name: str = "ext") -> Path:
    d = tmp_path / name
    d.mkdir(mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def _write_lease(
    directory: Path,
    base: str,
    allow: list[str],
    *,
    name: str = "lease.toml",
    deny: list[str] | None = None,
    max_files: int | None = None,
    forbid_new: bool = False,
) -> Path:
    lines = ["schema = 1", f'base = "{base}"', f"allow_globs = {json.dumps(allow)}"]
    if deny is not None:
        lines.append(f"deny_globs = {json.dumps(deny)}")
    if max_files is not None:
        lines.append(f"max_touched_files = {max_files}")
    if forbid_new:
        lines.append("forbid_new_files = true")
    path = directory / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _setup_repo(
    tmp_path: Path,
    *,
    name: str = "repo",
    mode: str = "team",
    cargo: CargoLockPolicy = CargoLockPolicy(),
    include_policy: bool = True,
    layer_rules: tuple[LayerRule, ...] = (),
) -> tuple[Path, str]:
    repo = tmp_path / name
    files: dict[str, str] = {
        "src/app.py": "def run():\n    return 1\n",
        "Cargo.lock": LOCK_V1,
    }
    if include_policy:
        files[CONFIG_REL] = format_config(
            target="main", mode=mode, cargo_lock=cargo, layer_rules=layer_rules,
        )
        files[BASELINE_REL] = format_baseline_toml([], {}, {})
    oid = git_init_and_commit(repo, files)
    return repo, oid


def test_x23_x24_all_thirteen_rules_are_non_waivable(tmp_path, monkeypatch, capsys):
    assert len(LEASE_RULES) == 4 and len(CARGO_RULES) == 9 and len(ALL_NEW_RULES) == 13
    assert ALL_NEW_RULES <= NON_WAIVABLE_RULES
    repo, _ = _setup_repo(tmp_path)
    monkeypatch.setattr(cli_full, "_require_interactive_tty", lambda _verb: True)

    # X23: CLI `goodfence waive` rejects every single one of the 13 rules with exit 2.
    for rule in sorted(ALL_NEW_RULES):
        rc = cli.main([
            "waive", "--root", str(repo), "--id", f"W-{rule}",
            "--rule", rule, "--reason", "try waive", "--expires", "2099-01-01",
        ])
        assert rc == 2
        assert "non-waivable" in capsys.readouterr().err

    # X24: Supplying any of the 13 rules in waivers.toml is rejected as non-waivable.
    rows = "\n".join(
        f'[[waiver]]\nid = "W-{i}"\nrule = "{rule}"\nreason = "bad"\nexpires = "2099-01-01"\n'
        for i, rule in enumerate(sorted(ALL_NEW_RULES))
    )
    active, findings = load_and_check_waivers(rows, as_of=TODAY)
    assert active == []
    assert len(findings) == 13
    assert {f.actual for f in findings} == ALL_NEW_RULES
    assert all(f.rule == "goodfence-baseline-invalid" for f in findings)


def test_x16_bootstrap_suppresses_success_notice_on_lease_failure(tmp_path):
    repo, base = _setup_repo(tmp_path, include_policy=False)
    ext = _ext_dir(tmp_path)
    lease = _write_lease(ext, base, ["src/**"])
    git_run(repo, "checkout", "-b", "boot")
    (repo / ".goodfence").mkdir()
    (repo / CONFIG_REL).write_text(format_config(target="main", mode="team"), encoding="utf-8")
    (repo / BASELINE_REL).write_text(format_baseline_toml([], {}, {}), encoding="utf-8")
    git_commit_all(repo, "bootstrap policy outside lease")

    out = policy.evaluate_policy_check(
        repo, None, target_ref="main", ci_mode=True, as_of=TODAY, lease_path=str(lease),
    )
    assert out.fatal_error is None
    assert any(f.rule == "goodfence-lease-out-of-scope" for f in out.findings)
    assert not any(n.startswith("[BOOTSTRAP]") for n in out.notices)


@pytest.mark.parametrize("owner,slow,only,expected", [
    pytest.param(policy, "compute_prospective_merge_tree", (), "goodfence-lease-out-of-scope", id="merge-of-the-policy-check"),
    pytest.param(lease_git, "_spawn_child", ("rev-parse",), "goodfence-lease-invalid", id="opening-the-session"),
    pytest.param(lease_git, "_spawn_child", ("ls-tree",), "goodfence-lease-invalid", id="checking-the-lease"),
    pytest.param(lease_git, "_spawn_child", ("rev-parse", "ls-tree"), "goodfence-lease-invalid", id="both-together"),
])
def test_lease_deadline_counts_only_the_work_of_the_lease(tmp_path, monkeypatch, owner, slow, only, expected):
    """On a busy machine the merge before the lease check can take longer than the lease may."""
    repo, base = _setup_repo(tmp_path)
    lease = _write_lease(_ext_dir(tmp_path), base, ["src/**"])
    git_run(repo, "checkout", "-b", "outside")
    (repo / "notes.txt").write_text("x\n", encoding="utf-8")
    git_commit_all(repo, "a file outside the lease")
    passed = [0.0]
    monkeypatch.setattr(lease_git, "time", SimpleNamespace(monotonic=lambda: time.monotonic() + passed[0], sleep=time.sleep))
    real = getattr(owner, slow)

    def takes_long(*args, **kwargs):
        if not only or set(only) & set(args[0]):
            # Two steps that are each within the limit are over it together.
            passed[0] += (2.4 / max(1, len(only) ** 2)) * lease_git.LEASE_DEADLINE_SECONDS
        return real(*args, **kwargs)

    monkeypatch.setattr(owner, slow, takes_long)
    out = policy.evaluate_policy_check(repo, None, target_ref="main", ci_mode=True, as_of=TODAY, lease_path=str(lease))
    assert out.fatal_error is None
    assert {f.rule for f in out.findings if f.rule in LEASE_RULES} == {expected}


def test_x17_x18_x19_early_returns_preserve_independent_findings(tmp_path):
    # X17: Policy alias failure + lease violation both appear.
    repo1, base1 = _setup_repo(tmp_path, name="r1")
    ext = _ext_dir(tmp_path)
    lease1 = _write_lease(ext, base1, ["src/**"], name="l1.toml")
    git_run(repo1, "checkout", "-b", "alias")
    git_stage_blob(repo1, ".Goodfence/config.toml", "schema = 1\n")
    git_run(repo1, "commit", "-m", "alias")
    out1 = policy.evaluate_policy_check(
        repo1, None, target_ref="main", ci_mode=True, as_of=TODAY, lease_path=str(lease1),
    )
    rules1 = {f.rule for f in out1.findings}
    assert {"goodfence-policy-alias", "goodfence-lease-out-of-scope"} <= rules1

    # X18: Local pin drift + lease violation both appear.
    repo2, base2 = _setup_repo(tmp_path, name="r2", mode="local")
    assert policy.write_local_policy_pin(repo2) is not None
    lease2 = _write_lease(ext, base2, ["src/**"], name="l2.toml")
    (repo2 / CONFIG_REL).write_text(format_config(target="main", mode="local", warn_lines=900), encoding="utf-8")
    out2 = policy.evaluate_policy_check(
        repo2, None, target_ref="main", ci_mode=False, as_of=TODAY, lease_path=str(lease2),
    )
    rules2 = {f.rule for f in out2.findings}
    assert {"goodfence-policy-drift", "goodfence-lease-out-of-scope"} <= rules2

    # X19: Cargo input failure + lease violation both appear.
    repo3, base3 = _setup_repo(tmp_path, name="r3", cargo=CargoLockPolicy(enabled=True))
    lease3 = _write_lease(ext, base3, ["src/**"], name="l3.toml")
    git_run(repo3, "checkout", "-b", "broken-lock")
    (repo3 / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
    git_commit_all(repo3, "broken cargo lock outside lease")
    out3 = policy.evaluate_policy_check(
        repo3, None, target_ref="main", ci_mode=True, as_of=TODAY, lease_path=str(lease3),
    )
    rules3 = {f.rule for f in out3.findings}
    assert {"goodfence-lockfile-unsupported-version", "goodfence-lease-out-of-scope"} <= rules3


def test_x21_x22_x26_x27_cross_feature_orthogonality_and_single_ci_diff(tmp_path, monkeypatch):
    # X21: Lease allows Cargo.lock, Cargo forbids added edge -> Cargo fails, lease passes.
    repo1, base1 = _setup_repo(tmp_path, name="r21", cargo=CargoLockPolicy(enabled=True))
    ext = _ext_dir(tmp_path)
    lease1 = _write_lease(ext, base1, ["Cargo.lock"], name="l21.toml")
    git_run(repo1, "checkout", "-b", "edge")
    (repo1 / "Cargo.lock").write_text(LOCK_EDGE, encoding="utf-8")
    git_commit_all(repo1, "add edge")

    # X26: Count git_diff_name_status_z calls in CI -> exactly 1 authoritative T->P comparison!
    diff_calls: list[tuple[str, str | None]] = []
    real_diff = policy.git_diff_name_status_z

    def count_diff(repo, rev_a, rev_b=None, **kw):
        diff_calls.append((rev_a, rev_b))
        return real_diff(repo, rev_a, rev_b, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(policy, "git_diff_name_status_z", count_diff)
        out1 = policy.evaluate_policy_check(
            repo1, None, target_ref="main", ci_mode=True, as_of=TODAY, lease_path=str(lease1),
        )
        assert [f.rule for f in out1.findings] == ["goodfence-lockfile-dep-added"]
        assert out1.meta["lease"] == {"base": base1, "touched_files": 1}
        assert len(diff_calls) == 1

    # X22: Cargo authorizes version change (V=true), lease excludes Cargo.lock -> lease fails, Cargo passes.
    repo2, base2 = _setup_repo(
        tmp_path, name="r22", cargo=CargoLockPolicy(enabled=True, allow_version_change=True),
    )
    lease2 = _write_lease(ext, base2, ["src/**"], name="l22.toml")
    git_run(repo2, "checkout", "-b", "bump")
    (repo2 / "Cargo.lock").write_text(LOCK_V2, encoding="utf-8")
    git_commit_all(repo2, "authorized bump outside lease")
    out2 = policy.evaluate_policy_check(
        repo2, None, target_ref="main", ci_mode=True, as_of=TODAY, lease_path=str(lease2),
    )
    assert [f.rule for f in out2.findings] == ["goodfence-lease-out-of-scope"]

    # X27: Local L != B -> lease compares against L while structural/Cargo compare against merge-base B.
    repo3, base3 = _setup_repo(tmp_path, name="r27", cargo=CargoLockPolicy(enabled=True))
    git_run(repo3, "checkout", "-b", "topic")
    (repo3 / "src/app.py").write_text("def run():\n    return 2\n", encoding="utf-8")
    mid = git_commit_all(repo3, "mid commit")
    assert mid != base3
    # Lease anchored at mid (L=mid) allows only src/extra.py; worktree edits src/extra.py (clean vs L, clean vs B).
    lease3 = _write_lease(ext, mid, ["src/extra.py"], name="l27.toml")
    (repo3 / "src/extra.py").write_text("x = 1\n", encoding="utf-8")
    out3 = policy.evaluate_policy_check(
        repo3, None, target_ref="main", ci_mode=False, as_of=TODAY, lease_path=str(lease3),
    )
    assert out3.fatal_error is None and not out3.findings
    assert out3.meta["lease"] == {"base": mid, "touched_files": 1}


@pytest.mark.parametrize("layered", [False, True])
def test_x25_cargo_only_config_change_preserves_structural_scan_reuse(tmp_path, monkeypatch, layered):
    rules = (
        (
            LayerRule(
                id="no-self",
                langs=("python",),
                from_globs=("src/a/**",),
                to_globs=("src/b/**",),
                to_external=(),
                except_from=(),
                dev=True,
                reason="sep",
                waivable=False,
            ),
        )
        if layered else ()
    )
    repo, _ = _setup_repo(
        tmp_path,
        cargo=CargoLockPolicy(enabled=True, allow_version_change=True),
        layer_rules=rules,
    )
    git_run(repo, "checkout", "-b", "tighten-cargo")
    # Tighten Cargo permission alongside a code change -> Case C must scan repository ONCE!
    (repo / CONFIG_REL).write_text(
        format_config(
            target="main",
            mode="team",
            cargo_lock=CargoLockPolicy(enabled=True, allow_version_change=False),
            layer_rules=rules,
        ),
        encoding="utf-8",
    )
    (repo / "src/app.py").write_text("def run():\n    return 7\n", encoding="utf-8")
    git_commit_all(repo, "tighten cargo and edit code")

    scan_count = 0
    real_scan = policy._scan_for_policy

    def counted(*args, **kwargs):
        nonlocal scan_count
        scan_count += 1
        return real_scan(*args, **kwargs)

    monkeypatch.setattr(policy, "_scan_for_policy", counted)
    out = policy.evaluate_policy_check(repo, None, target_ref="main", ci_mode=True, as_of=TODAY)
    assert out.fatal_error is None and not out.findings
    assert scan_count == 1


def test_x28_disabled_feature_parity_and_zero_cargo_parses(tmp_path, monkeypatch, capsys):
    repo, _ = _setup_repo(tmp_path)
    from goodfence import lockfile_cargo

    monkeypatch.setattr(
        lockfile_cargo,
        "parse_cargo_lock",
        lambda *_a, **_kw: pytest.fail("disabled Cargo must invoke parser 0 times"),
    )
    rc = cli.main(["check", "--root", str(repo), "--ci", "--target", "main", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert "lease" not in payload
    assert "lockfiles" not in payload


def test_x29_stop_hook_defensively_rejects_standalone_lease_payload(tmp_path, monkeypatch, capsys):
    repo, base = _setup_repo(tmp_path)
    standalone = json.dumps({
        "ok": True,
        "mode": "lease",
        "base": base,
        "touched_files": 0,
        "hard_fail": 0,
        "warn": 0,
        "findings": [],
    })
    monkeypatch.setattr(
        hook,
        "run_goodfence_subprocess",
        lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout=standalone, stderr=""),
    )
    rc = hook.run_hook_stop(
        repo=repo,
        payload={"session_id": "s-lease-reject", "stop_hook_active": False},
    )
    assert rc == 2
    assert "standalone lease payload" in capsys.readouterr().err


def test_integrated_json_sarif_text_and_cli_parser_guards(tmp_path, capsys):
    repo, base = _setup_repo(tmp_path, cargo=CargoLockPolicy(enabled=True))
    ext = _ext_dir(tmp_path)
    lease = _write_lease(ext, base, ["src/**"], deny=["src/denied.py"])
    git_run(repo, "checkout", "-b", "both-fail")
    (repo / "src/denied.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "Cargo.lock").write_text(LOCK_EDGE, encoding="utf-8")
    git_commit_all(repo, "lease + cargo fail")

    # Integrated JSON: 8 exact finding fields, lease metadata, ASCII-safe.
    out_json = ext / "report.json"
    rc = cli.main([
        "check", "--root", str(repo), "--ci", "--target", "main",
        "--lease", str(lease), "--format", "json", "--output", str(out_json),
    ])
    assert rc == 1
    assert stat.S_IMODE(out_json.stat().st_mode) == 0o600
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["lease"] == {"base": base, "touched_files": 2}
    rules = {f["rule"] for f in payload["findings"]}
    assert rules == {"goodfence-lease-out-of-scope", "goodfence-lockfile-dep-added"}
    expected_keys = {"severity", "rule", "file", "line", "symbol", "expected", "actual", "detail"}
    for row in payload["findings"]:
        assert set(row.keys()) == expected_keys

    # Integrated SARIF: error level, normal rule descriptors, goodfence/v1 fingerprints, no source URLs leaked.
    out_sarif = ext / "report.sarif"
    rc_s = cli.main([
        "check", "--root", str(repo), "--ci", "--target", "main",
        "--lease", str(lease), "--format", "sarif", "--output", str(out_sarif),
    ])
    assert rc_s == 1
    sarif_text = out_sarif.read_text(encoding="utf-8")
    assert "crates.io-index" not in sarif_text
    doc = json.loads(sarif_text)
    run = doc["runs"][0]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == rules
    for res in run["results"]:
        assert res["level"] == "error"
        assert "goodfence/v1" in res["partialFingerprints"]

    # Integrated text mode
    rc_t = cli.main([
        "check", "--root", str(repo), "--ci", "--target", "main", "--lease", str(lease),
    ])
    assert rc_t == 1
    txt = capsys.readouterr().out
    assert "goodfence-lease-out-of-scope" in txt and "goodfence-lockfile-dep-added" in txt

    # CLI parser rejects duplicate, empty, and abbreviated --lease options (exit 2).
    for bad_argv in (
        ["check", "--lease", str(lease), "--lease", str(lease)],
        ["check", "--lease", ""],
        ["check", "--leas", str(lease)],
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main(bad_argv)
        assert exc.value.code == 2


def test_l68_l69_l70_l71_l72_output_custody_on_every_exit_path(tmp_path, monkeypatch):
    repo, base = _setup_repo(tmp_path)
    ext = _ext_dir(tmp_path)
    lease = _write_lease(ext, base, ["src/**"])
    orig_lease_bytes = lease.read_bytes()

    # L69: Invalid --as-of with --output == --lease -> exit 2, lease untouched!
    assert cli.main([
        "check", "--root", str(repo), "--lease", str(lease),
        "--output", str(lease), "--as-of", "not-a-date",
    ]) == 2
    assert lease.read_bytes() == orig_lease_bytes

    # L70: Missing repository with --output == --lease -> exit 2, lease untouched!
    assert cli.main([
        "check", "--root", str(tmp_path / "missing-repo"), "--lease", str(lease),
        "--output", str(lease),
    ]) == 2
    assert lease.read_bytes() == orig_lease_bytes

    # Format conflict with --output == --lease -> exit 2, lease untouched!
    assert cli.main([
        "check", "--root", str(repo), "--lease", str(lease),
        "--output", str(lease), "--json", "--format", "sarif",
    ]) == 2
    assert lease.read_bytes() == orig_lease_bytes

    # L71: --output inside current repo or sibling linked worktree -> exit 2, untouched!
    sib = tmp_path / "sibling_wt"
    git_run(repo, "worktree", "add", "-b", "sib", str(sib))
    for bad_out in (repo / "report.json", sib / "report.json"):
        assert cli.main([
            "check", "--root", str(repo), "--lease", str(lease), "--output", str(bad_out), "--json",
        ]) == 2
        assert not bad_out.exists()

    # L72: Existing safe output swapped after preflight -> publication refused (exit 2), swapped file untouched!
    target_out = ext / "existing.json"
    target_out.write_bytes(b"original\n")
    os.chmod(target_out, 0o640)
    real_replace = safeio._replace_at
    swapped = False

    def swap_before_replace(fd, name, data, mode, **kw):
        nonlocal swapped
        if not swapped:
            swapped = True
            target_out.write_bytes(b"swapped-by-attacker\n")
        return real_replace(fd, name, data, mode, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(sarif, "_replace_at", swap_before_replace)
        rc_swap = cli.main([
            "check", "--root", str(repo), "--target", "main",
            "--lease", str(lease), "--output", str(target_out), "--json",
        ])
        assert rc_swap == 2
        assert target_out.read_bytes() == b"swapped-by-attacker\n"
        assert not any(p.name.endswith(".tmp") for p in ext.iterdir())

    # Existing safe output preserves its safe mode (0o640) on valid publication.
    rc_ok = cli.main([
        "check", "--root", str(repo), "--target", "main",
        "--lease", str(lease), "--output", str(target_out), "--json",
    ])
    assert rc_ok == 0
    assert stat.S_IMODE(target_out.stat().st_mode) == 0o640

    # Syntactically invalid lease with valid external output -> exit 1 report published safely!
    bad_schema = ext / "bad_schema.toml"
    bad_schema.write_text('schema = 99\nbase = "HEAD"\nallow_globs = ["src/**"]\n', encoding="utf-8")
    os.chmod(bad_schema, 0o600)
    bad_out = ext / "invalid_report.json"
    rc_inv = cli.main([
        "check", "--root", str(repo), "--target", "main",
        "--lease", str(bad_schema), "--output", str(bad_out), "--json",
    ])
    assert rc_inv == 1
    inv_doc = json.loads(bad_out.read_text(encoding="utf-8"))
    assert inv_doc["lease"] == {"base": None, "touched_files": None}
    assert [f["rule"] for f in inv_doc["findings"]] == ["goodfence-lease-invalid"]

    # L68: Lease replaced after evaluation before finalization -> no exit-0 verdict!
    real_eval_wt = policy._evaluate_worktree_check

    def mutate_lease_after_eval(*args, **kwargs):
        res = real_eval_wt(*args, **kwargs)
        lease.write_text(f'schema = 1\nbase = "{base}"\nallow_globs = ["**"]\n', encoding="utf-8")
        os.chmod(lease, 0o600)
        return res

    monkeypatch.setattr(policy, "_evaluate_worktree_check", mutate_lease_after_eval)
    rc_mut_no_out = cli.main(["check", "--root", str(repo), "--target", "main", "--lease", str(lease)])
    assert rc_mut_no_out == 1
    # Re-write lease back and verify with --output -> exit 2, output untouched!
    safe_out = ext / "untouched.json"
    safe_out.write_bytes(b"keep\n")
    os.chmod(safe_out, 0o600)
    rc_mut_out = cli.main([
        "check", "--root", str(repo), "--target", "main",
        "--lease", str(lease), "--output", str(safe_out), "--json",
    ])
    assert rc_mut_out == 2
    assert safe_out.read_bytes() == b"keep\n"


def test_nongit_lease_nonutf8_serialization_and_standalone_parity(tmp_path, capsys):
    # Non-Git directory with --lease produces goodfence-lease-invalid alongside usable verdict.
    ng = tmp_path / "nongit"
    (ng / ".goodfence").mkdir(parents=True)
    (ng / CONFIG_REL).write_text(format_config(target=None, mode="local"), encoding="utf-8")
    (ng / BASELINE_REL).write_text(format_baseline_toml([], {}, {}), encoding="utf-8")
    (ng / "app.py").write_text("x = 1\n", encoding="utf-8")
    ext = _ext_dir(tmp_path)
    lease = _write_lease(ext, "a" * 40, ["**"])
    assert cli.main(["check", "--root", str(ng), "--lease", str(lease), "--json"]) == 1
    ng_doc = json.loads(capsys.readouterr().out)
    assert [f["rule"] for f in ng_doc["findings"]] == ["goodfence-lease-invalid"]
    assert ng_doc["lease"] == {"base": None, "touched_files": None}

    # Non-UTF-8 filename in integrated JSON uses ./@bytes/<hex> and SARIF percent-encodes original bytes,
    # and standalone lease-check agrees with integrated check --lease on lease findings.
    repo, base = _setup_repo(tmp_path, name="binrepo")
    lease_b = _write_lease(ext, base, ["src/**"], name="bin.toml")
    raw_name = b"bad_\xff.txt"
    try:
        fd = os.open(os.fsencode(repo) + b"/" + raw_name, os.O_CREAT | os.O_WRONLY, 0o600)
    except OSError as exc:
        if exc.errno != errno.EILSEQ:
            raise
        git_stage_blob(repo, raw_name, b"x\n")
    else:
        try:
            os.write(fd, b"x\n")
        finally:
            os.close(fd)

    assert cli.main(["lease-check", "--root", str(repo), "--lease", str(lease_b), "--json"]) == 1
    standalone = json.loads(capsys.readouterr().out)
    assert cli.main(["check", "--root", str(repo), "--target", "main", "--lease", str(lease_b), "--json"]) == 1
    integrated = json.loads(capsys.readouterr().out)
    assert integrated["findings"] == standalone["findings"]
    assert integrated["findings"][0]["file"] == "./@bytes/" + raw_name.hex()

    assert cli.main(["check", "--root", str(repo), "--target", "main", "--lease", str(lease_b), "--format", "sarif"]) == 1
    sarif_doc = json.loads(capsys.readouterr().out)
    uri = sarif_doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "bad_%FF.txt"


def test_x30_deterministic_verdict_across_hash_seeds_and_record_order(tmp_path):
    repo_a, base_a = _setup_repo(tmp_path, name="det_a", cargo=CargoLockPolicy(enabled=True))
    repo_b, base_b = _setup_repo(tmp_path, name="det_b", cargo=CargoLockPolicy(enabled=True))
    ext = _ext_dir(tmp_path)
    lease_a = _write_lease(ext, base_a, ["src/**"], name="da.toml")
    lease_b = _write_lease(ext, base_b, ["src/**"], name="db.toml")

    # Reverse package order in repo_b's Cargo.lock -> must yield byte-identical Cargo findings!
    rev_edge = (
        f'version = 4\n\n[[package]]\nname = "other"\nversion = "1.0.0"\nsource = "{REG}"\nchecksum = "{CHK_B}"\n\n'
        f'[[package]]\nname = "dep"\nversion = "1.0.0"\nsource = "{REG}"\nchecksum = "{CHK_A}"\n\n'
        '[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["other 1.0.0", "dep 1.0.0"]\n'
    )
    for repo, lock_txt in ((repo_a, LOCK_EDGE), (repo_b, rev_edge)):
        git_run(repo, "checkout", "-b", "det")
        (repo / "Cargo.lock").write_text(lock_txt, encoding="utf-8")
        git_commit_all(repo, "edge change")

    outputs = []
    for seed, repo, lease in (("1", repo_a, lease_a), ("42", repo_b, lease_b)):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        proc = subprocess.run(
            [
                sys.executable, "-m", "goodfence", "check", "--root", str(repo),
                "--ci", "--target", "main", "--lease", str(lease), "--format", "sarif",
            ],
            capture_output=True, text=True, env=env, check=False,
        )
        assert proc.returncode == 1
        outputs.append(proc.stdout)
    assert outputs[0] == outputs[1]


def test_integration_mutant_kills(tmp_path, monkeypatch):
    # Mutant: dropping independent findings on early return (X17) must fail.
    repo, base = _setup_repo(tmp_path)
    ext = _ext_dir(tmp_path)
    lease = _write_lease(ext, base, ["src/**"])
    git_run(repo, "checkout", "-b", "alias")
    git_stage_blob(repo, ".Goodfence/config.toml", "schema = 1\n")
    git_run(repo, "commit", "-m", "alias")
    live = policy.evaluate_policy_check(
        repo, None, target_ref="main", ci_mode=True, as_of=TODAY, lease_path=str(lease),
    )
    assert "goodfence-lease-out-of-scope" in {f.rule for f in live.findings}
    with monkeypatch.context() as mp:
        mp.setattr(policy, "_finalize_outcome", lambda out, _st: out)
        mutated = policy.evaluate_policy_check(
            repo, None, target_ref="main", ci_mode=True, as_of=TODAY, lease_path=str(lease),
        )
        assert "goodfence-lease-out-of-scope" not in {f.rule for f in mutated.findings}

    # Mutant: removing a new rule from NON_WAIVABLE_RULES allows waiving it (X24).
    waiver_toml = '[[waiver]]\nid = "W-1"\nrule = "goodfence-lease-out-of-scope"\nreason = "x"\nexpires = "2099-01-01"\n'
    assert load_and_check_waivers(waiver_toml, as_of=TODAY)[0] == []
    from goodfence import waivers

    monkeypatch.setattr(waivers, "NON_WAIVABLE_RULES", NON_WAIVABLE_RULES - {"goodfence-lease-out-of-scope"})
    assert len(load_and_check_waivers(waiver_toml, as_of=TODAY)[0]) == 1
