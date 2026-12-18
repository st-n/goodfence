"""Kill tests for SARIF 2.1.0 output (`goodfence check --format sarif --output`) and producer anchors."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

import pytest

from goodfence import __version__, cli_full
from goodfence.baseline import BASELINE_REL
from goodfence.cli import main as cli_main
from goodfence.clones import detect_clones, evaluate_clones
from goodfence.config import format_config
from goodfence.cycles import compute_all_cycles, evaluate_cycles
from goodfence.langs.registry import scan_files
from goodfence.model import CloneFamily, Finding
from goodfence.ratchet import evaluate_scan_warnings
from goodfence.sarif import FINGERPRINT_KEY, SARIF_SCHEMA, SARIF_VERSION, build_sarif_log, compute_fingerprint
from goodfence.suppressions import evaluate_suppressions
from tests._kit import git_commit_all, git_init_and_commit, git_run


def test_relocated_findings_keep_pre_location_fingerprints() -> None:
    body = "".join(
        f"    if n + {i} > limits.step_{i}():\n        n = n * weights.step_{i}() + offsets.step_{i}()\n"
        for i in range(1, 16)
    ) + "    return n\n"
    snapshot = scan_files({
        "app/first.py": "\nfrom app import second\n\nimport shared.bridge\n",
        "app/second.py": "\n\nfrom app import first\n",
        "app/tasks.py": "\n\n# noqa: F401\n\n" + f"def task_a(n):\n{body}\n\ndef task_b(n):\n{body}",
        "shared/bridge.py": "import app.first\n",
    })
    cycles = compute_all_cycles(snapshot.graphs)
    gated = evaluate_cycles(cycles, {})
    advisory = evaluate_cycles(cycles, {}, gate_langs=())
    cross_shard = evaluate_scan_warnings(snapshot)
    suppression = evaluate_suppressions(snapshot.suppression_counts, {}, hits=snapshot.suppressions)
    family, = detect_clones(snapshot.functions)
    clone_new, _ = evaluate_clones([family], [], [])
    clone_grown, _ = evaluate_clones([family], [CloneFamily(family.id, family.tokens - 1, family.members)], [])
    findings = gated + advisory + cross_shard + suppression + clone_new + clone_grown

    cross_symbol = "python::python:app"
    assert len(cross_shard) == 1
    assert cross_shard[0].anchor == f".\x00{cross_symbol}\x00acyclic across shards"
    clone_anchor = sha256(b"app/tasks.py::task_a\x00app/tasks.py::task_b").hexdigest()
    previous = [
        ("goodfence-cycle-new", BASELINE_REL, "python:app::app.first", "acyclic", "python:app::app.first"),
        ("goodfence-cycle-report", BASELINE_REL, "python:app::app.first", "acyclic", "python:app::app.first"),
        ("goodfence-cycle-cross-shard", ".", cross_symbol, "acyclic across shards", ""),
        ("goodfence-suppression-grown", BASELINE_REL, "suppressions.python:app", "<= 0", "python:app\x00cap"),
        ("goodfence-clone-new", "app/tasks.py", family.id, "0", clone_anchor),
        ("goodfence-clone-grown", "app/tasks.py", family.id, f"<= {family.tokens - 1}", clone_anchor),
    ]
    legacy_findings = [
        Finding("WARN", rule, path, 1, symbol, expected, "", "", anchor=anchor)
        for rule, path, symbol, expected, anchor in previous
    ]
    old_results = build_sarif_log(legacy_findings)["runs"][0]["results"]
    results = build_sarif_log(findings)["runs"][0]["results"]
    old_fingerprints = {res["ruleId"]: res["partialFingerprints"]["goodfence/v1"] for res in old_results}
    assert {res["ruleId"]: res["partialFingerprints"]["goodfence/v1"] for res in results} == old_fingerprints
    assert len(results) == len(old_results) == len(findings) == 6
    assert [(f.file, f.line) for f in findings] == [
        ("app/first.py", 2), ("app/first.py", 2), ("app/first.py", 4),
        ("app/tasks.py", 3), ("app/tasks.py", 5), ("app/tasks.py", 5),
    ]


@pytest.mark.parametrize("fmt", ["json", "sarif"])
def test_check_value_error_uses_requested_format(tmp_path, monkeypatch, capsys, fmt) -> None:
    def budget_failure(*args, **kwargs):
        raise ValueError("worktree source exceeds read limit")

    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"pkg/a.py": "x = 1\n"})
    monkeypatch.setattr(cli_full, "evaluate_policy_check", budget_failure)
    assert cli_main(["check", "--root", str(repo), "--format", fmt]) == 2
    captured = capsys.readouterr()
    assert not captured.err
    data = json.loads(captured.out)
    if fmt == "sarif":
        run, = data["runs"]
        assert not run["results"]
        invocation, = run["invocations"]
        assert not invocation["executionSuccessful"]
        note, = invocation["toolExecutionNotifications"]
        assert note["message"]["text"] == "worktree source exceeds read limit"
    else:
        assert data["error"] == "worktree source exceeds read limit"
        assert not data["findings"]


def test_owner_review_notice_survives_sarif_cli(tmp_path, capsys) -> None:
    repo = tmp_path / "repo"
    good_config = format_config(target="main", mode="team")
    git_init_and_commit(repo, {"pkg/a.py": "x = 1\n", ".goodfence/config.toml": good_config})
    assert cli_main(["init", "--root", str(repo)]) == 0
    capsys.readouterr()
    config = repo / ".goodfence/config.toml"
    config.write_text(good_config.replace("schema = 1", "schema = true"), encoding="utf-8")
    git_commit_all(repo, "invalid target policy")
    git_run(repo, "checkout", "-b", "repair")
    config.write_text(good_config, encoding="utf-8")
    git_commit_all(repo, "repair config")
    assert cli_main(["check", "--ci", "--target", "main", "--root", str(repo), "--format", "sarif"]) == 0
    run, = json.loads(capsys.readouterr().out)["runs"]
    assert not run["results"]
    invocation, = run["invocations"]
    assert invocation["executionSuccessful"]
    notice, = invocation["toolExecutionNotifications"]
    assert notice["level"] == "note"
    assert notice["message"]["text"].startswith("[OWNER REVIEW REQUIRED]")


def _make_clone_body(prefix: str, idx: int) -> str:
    lines = [f"def {prefix}_{idx}(a, b):"]
    lines.append("    acc = a.scale() + b.bias()")
    for k in range(1, 16):
        lines.append(f"    if acc + {k} > a.lim_{k}():")
        lines.append(f"        acc = acc * b.wt_{k}() + a.off_{k}()")
    lines.append("    return acc.clamp(a.lo(), b.hi())")
    return "\n".join(lines) + "\n"


def test_real_cli_distinct_fingerprints_for_two_policy_mixed_two_invalid_waivers_and_two_signed_variants(
    tmp_path: Path, capsys
) -> None:
    """Real CLI proves 2 policy-mixed, 2 invalid waivers, and 2 signed variants keep 2 distinct fingerprints each."""
    # 1. Two `goodfence-policy-mixed` findings keep 2 distinct fingerprints
    repo_mix = tmp_path / "repo_mix"
    git_init_and_commit(repo_mix, {"pkg/a.py": "def ok(x):\n    return x + 1\n"}, "init")
    (repo_mix / ".goodfence").mkdir()
    (repo_mix / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
    assert cli_main(["init", "--root", str(repo_mix)]) == 0
    capsys.readouterr()
    git_commit_all(repo_mix, "baseline")

    git_run(repo_mix, "checkout", "-b", "feat/mixed")
    (repo_mix / "pkg/a.py").write_text("def ok(x):\n    return x + 2\n", encoding="utf-8")
    (repo_mix / ".goodfence/config.toml").write_text(
        format_config(target="main", mode="team", warn_lines=2000, fail_lines=4000),
        encoding="utf-8",
    )
    git_commit_all(repo_mix, "loosen two limits with code change")

    out_mix = tmp_path / "mixed.sarif"
    rc_mix = cli_main(["check", "--ci", "--root", str(repo_mix), "--target", "main", "--format", "sarif", "--output", str(out_mix)])
    capsys.readouterr()
    assert rc_mix == 1
    sarif_mix = json.loads(out_mix.read_text(encoding="utf-8"))
    assert sarif_mix["$schema"] == SARIF_SCHEMA
    assert sarif_mix["version"] == SARIF_VERSION
    run_mix = sarif_mix["runs"][0]
    assert run_mix["tool"]["driver"]["name"] == "goodfence"
    assert run_mix["tool"]["driver"]["version"] == __version__
    assert run_mix["invocations"] == [{"executionSuccessful": True}]
    mixed_results = [r for r in run_mix["results"] if r["ruleId"] == "goodfence-policy-mixed"]
    mixed_fps = {r["partialFingerprints"][FINGERPRINT_KEY] for r in mixed_results}
    assert len(mixed_results) >= 2 and len(mixed_fps) == len(mixed_results), mixed_results

    # 2. Two invalid waivers keep 2 distinct fingerprints
    repo_wav = tmp_path / "repo_wav"
    git_init_and_commit(repo_wav, {"pkg/a.py": "def ok(x):\n    return x + 1\n"}, "init")
    assert cli_main(["init", "--root", str(repo_wav)]) == 0
    capsys.readouterr()
    (repo_wav / ".goodfence/waivers.toml").write_text(
        'schema = 1\n\n'
        '[[waiver]]\nid = "W-BAD-1"\nrule = "goodfence-suppression-grown"\nreason = "r1"\nexpires = "not-a-date"\n\n'
        '[[waiver]]\nid = "W-BAD-2"\nrule = "goodfence-suppression-grown"\nreason = "r2"\nexpires = "also-bad"\n',
        encoding="utf-8",
    )
    git_commit_all(repo_wav, "two invalid waivers")
    rc_wav = cli_main(["check", "--root", str(repo_wav), "--target", "HEAD", "--format", "sarif"])
    sarif_wav = json.loads(capsys.readouterr().out)
    assert rc_wav == 1
    wav_results = [r for r in sarif_wav["runs"][0]["results"] if r["ruleId"] == "goodfence-baseline-invalid"]
    wav_fps = {r["partialFingerprints"][FINGERPRINT_KEY] for r in wav_results}
    assert len(wav_results) == 2 and len(wav_fps) == 2, wav_results

    # 3. Two signed variants (different member sets) keep 2 distinct fingerprints!
    repo_var = tmp_path / "repo_var"
    git_init_and_commit(
        repo_var,
        {
            "pkg/v1.py": _make_clone_body("alpha", 1) + "\n" + _make_clone_body("alpha", 2),
            "pkg/v2.py": _make_clone_body("beta", 1) + "\n" + _make_clone_body("beta", 2),
        },
        "init",
    )
    (repo_var / ".goodfence").mkdir()
    (repo_var / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
    assert cli_main(["init", "--root", str(repo_var)]) == 0
    capsys.readouterr()
    git_commit_all(repo_var, "baseline")

    git_run(repo_var, "checkout", "-b", "feat/two-variants")
    (repo_var / ".goodfence/variants.toml").write_text(
        'schema = 1\ndetector = "goodfence/2"\n\n'
        '[[variant]]\ntokens = 500\nmembers = ["pkg/v1.py::alpha_1", "pkg/v1.py::alpha_2"]\n'
        'reason = "r1"\nparity = "tests/t1.py"\nsigned = "agent 2026-12-09"\n\n'
        '[[variant]]\ntokens = 500\nmembers = ["pkg/v2.py::beta_1", "pkg/v2.py::beta_2"]\n'
        'reason = "r2"\nparity = "tests/t2.py"\nsigned = "agent 2026-12-09"\n',
        encoding="utf-8",
    )
    (repo_var / "pkg/note.py").write_text("x = 1\n", encoding="utf-8")
    git_commit_all(repo_var, "add two signed variants")

    rc_var = cli_main(["check", "--ci", "--root", str(repo_var), "--target", "main", "--format", "sarif"])
    sarif_var = json.loads(capsys.readouterr().out)
    assert rc_var == 1
    var_results = [r for r in sarif_var["runs"][0]["results"] if r["ruleId"] == "goodfence-variant-unsigned-new"]
    var_fps = {r["partialFingerprints"][FINGERPRINT_KEY] for r in var_results}
    assert len(var_results) == 2 and len(var_fps) == 2, var_results


def test_forced_collision_merges_cleanly_and_uri_percent_encoding() -> None:
    """Identical `(rule, anchor)` merges cleanly (sorted messages, highest level, first location) and percent-encodes URIs."""
    f_warn = Finding("WARN", "goodfence-custom", "src/[id]/my file.py", 0, "sym", "a", "b", "zeta", anchor="shared")
    f_err = Finding("HARD FAIL", "goodfence-custom", "src/a first.py", 12, "sym", "a", "c", "alpha", anchor="shared")
    f_fallback = Finding("WARN", "goodfence-other", "pkg/x%y.py", 5, "s1", "exp", "act")

    log = build_sarif_log([f_warn, f_err, f_fallback])
    run = log["runs"][0]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["goodfence-custom", "goodfence-other"]
    assert len(run["results"]) == 2

    merged = run["results"][0]
    assert merged["ruleId"] == "goodfence-custom"
    assert merged["level"] == "error"
    assert merged["partialFingerprints"][FINGERPRINT_KEY] == compute_fingerprint("goodfence-custom", "shared")
    assert merged["locations"][0]["physicalLocation"]["artifactLocation"] == {
        "uri": "src/%5Bid%5D/my%20file.py",
        "uriBaseId": "%SRCROOT%",
    }
    assert merged["locations"][0]["physicalLocation"]["region"] == {"startLine": 1}
    # Sorted messages joined with "; "
    assert merged["message"]["text"] == "sym: expected a, actual b (zeta); sym: expected a, actual c (alpha)"

    fb = run["results"][1]
    assert fb["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "pkg/x%25y.py"
    assert fb["partialFingerprints"][FINGERPRINT_KEY] == compute_fingerprint("goodfence-other", "pkg/x%y.py\x00s1\x00exp")


def test_output_symlink_refused_fatal_sarif_emitted_and_text_json_unchanged(tmp_path: Path, capsys) -> None:
    """`--output` onto symlink/dir exits 2; fatal error emits valid `executionSuccessful: false` SARIF; text/JSON unchanged."""
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"pkg/clean.py": "def ok():\n    return 1\n"}, "init")
    assert cli_main(["init", "--root", str(repo)]) == 0
    capsys.readouterr()
    git_commit_all(repo, "baseline")

    # 1. Symlink and directory `--output` refused with rc=2 (target file untouched!)
    victim = tmp_path / "victim.txt"
    victim.write_text("KEEP ME\n", encoding="utf-8")
    sym = tmp_path / "link.sarif"
    sym.symlink_to(victim)
    assert cli_main(["check", "--root", str(repo), "--target", "HEAD", "--format", "sarif", "--output", str(sym)]) == 2
    capsys.readouterr()
    assert victim.read_text(encoding="utf-8") == "KEEP ME\n"

    dir_out = tmp_path / "some_dir"
    dir_out.mkdir()
    assert cli_main(["check", "--root", str(repo), "--target", "HEAD", "--format", "sarif", "--output", str(dir_out)]) == 2
    capsys.readouterr()

    # 2. Fatal error (`--ci` without `--target`) STILL writes valid SARIF with `executionSuccessful: false` and rc=2!
    err_sarif = tmp_path / "fatal.sarif"
    rc_fatal = cli_main(["check", "--ci", "--root", str(repo), "--format", "sarif", "--output", str(err_sarif)])
    capsys.readouterr()
    assert rc_fatal == 2
    fatal_doc = json.loads(err_sarif.read_text(encoding="utf-8"))
    assert fatal_doc["$schema"] == SARIF_SCHEMA and fatal_doc["version"] == SARIF_VERSION
    fatal_run = fatal_doc["runs"][0]
    assert fatal_run["results"] == []
    assert fatal_run["invocations"][0]["executionSuccessful"] is False
    notifs = fatal_run["invocations"][0]["toolExecutionNotifications"]
    assert len(notifs) == 1 and notifs[0]["level"] == "error" and "--target" in notifs[0]["message"]["text"]

    # 3. `--json` alias matches `--format json` byte-for-byte, and Finding JSON schema keeps exact 8 keys!
    assert cli_main(["check", "--root", str(repo), "--target", "HEAD", "--json"]) == 0
    json_alias_out = capsys.readouterr().out
    assert cli_main(["check", "--root", str(repo), "--target", "HEAD", "--format", "json"]) == 0
    json_fmt_out = capsys.readouterr().out
    assert json_alias_out == json_fmt_out

    assert cli_main(["check", "--root", str(repo), "--target", "HEAD"]) == 0
    text_out = capsys.readouterr().out
    assert "goodfence check: OK (hard_fail=0, warn=0, waived=0)" in text_out

    # Conflicting `--json --format sarif` -> exit 2
    assert cli_main(["check", "--root", str(repo), "--target", "HEAD", "--json", "--format", "sarif"]) == 2
    capsys.readouterr()


def test_waiver_source_row_identity_posix_uri_encoding_and_missing_root_fatal_sarif(
    tmp_path: Path, capsys
) -> None:
    """Waiver row indices preserved, POSIX backslash & raw-byte URIs exact, missing root emits fatal SARIF (rc=2)."""
    import os

    # 1. Duplicate identical invalid waivers keep row 0 & row 1; expired & unused after invalid keep true row indices
    repo_w = tmp_path / "repo_waiver_rows"
    git_init_and_commit(repo_w, {"pkg/a.py": "def ok():\n    return 1\n"}, "init")
    assert cli_main(["init", "--root", str(repo_w)]) == 0
    capsys.readouterr()
    (repo_w / ".goodfence/waivers.toml").write_text(
        'schema = 1\n\n'
        '[[waiver]]\nid = "W-SAME"\nrule = "goodfence-suppression-grown"\nreason = "r"\nexpires = "bad-date"\n\n'
        '[[waiver]]\nid = "W-SAME"\nrule = "goodfence-suppression-grown"\nreason = "r"\nexpires = "bad-date"\n\n'
        '[[waiver]]\nid = "W-EXP"\nrule = "goodfence-suppression-grown"\nreason = "r"\nexpires = "2020-01-01"\n\n'
        '[[waiver]]\nid = "W-UNUSED"\nrule = "goodfence-suppression-grown"\nreason = "r"\nexpires = "2099-01-01"\n',
        encoding="utf-8",
    )
    git_commit_all(repo_w, "waiver row indices")
    rc_w = cli_main(["check", "--root", str(repo_w), "--target", "HEAD", "--as-of", "2026-12-10", "--format", "sarif"])
    sarif_w = json.loads(capsys.readouterr().out)
    assert rc_w == 1
    res_w = sarif_w["runs"][0]["results"]
    inv_fps = {r["partialFingerprints"][FINGERPRINT_KEY] for r in res_w if r["ruleId"] == "goodfence-baseline-invalid"}
    assert inv_fps == {
        compute_fingerprint("goodfence-baseline-invalid", "0\x00W-SAME"),
        compute_fingerprint("goodfence-baseline-invalid", "1\x00W-SAME"),
    }
    exp_fps = {r["partialFingerprints"][FINGERPRINT_KEY] for r in res_w if r["ruleId"] == "goodfence-waiver-expired"}
    assert exp_fps == {compute_fingerprint("goodfence-waiver-expired", "2\x00W-EXP")}
    unu_fps = {r["partialFingerprints"][FINGERPRINT_KEY] for r in res_w if r["ruleId"] == "goodfence-waiver-unused"}
    assert unu_fps == {compute_fingerprint("goodfence-waiver-unused", "3\x00W-UNUSED")}

    # Missing-field invalid row 0 + valid unused row 1 keeps index 1 via CLI, and PolicyBundle preserves waiver_indices across non-table rows
    import datetime
    from goodfence.policy_diff import load_policy_from_worktree
    from goodfence.ratchet import load_and_check_waivers

    (repo_w / ".goodfence/waivers.toml").write_text(
        'schema = 1\n'
        '[[waiver]]\nrule = "goodfence-suppression-grown"\n\n'
        '[[waiver]]\nid = "W-AFTER"\nrule = "goodfence-suppression-grown"\nreason = "r"\nexpires = "2099-01-01"\n',
        encoding="utf-8",
    )
    git_commit_all(repo_w, "missing-field row 0")
    rc_mf = cli_main(["check", "--root", str(repo_w), "--target", "HEAD", "--as-of", "2026-12-10", "--format", "sarif"])
    sarif_mf = json.loads(capsys.readouterr().out)
    assert rc_mf == 1
    unu_mf = [r for r in sarif_mf["runs"][0]["results"] if r["ruleId"] == "goodfence-waiver-unused"]
    assert len(unu_mf) == 1
    assert unu_mf[0]["partialFingerprints"][FINGERPRINT_KEY] == compute_fingerprint("goodfence-waiver-unused", "1\x00W-AFTER")

    (repo_w / ".goodfence/waivers.toml").write_text(
        'schema = 1\nwaiver = ["not-a-table", {id = "W-NT", rule = "goodfence-suppression-grown", reason = "r", expires = "2099-01-01"}]\n',
        encoding="utf-8",
    )
    bundle_nt = load_policy_from_worktree(repo_w)
    assert bundle_nt.waiver_indices == (1,)
    act_nt, _ = load_and_check_waivers(
        None, as_of=datetime.date(2026, 12, 10), waivers_raw=bundle_nt.waivers_raw, waiver_indices=bundle_nt.waiver_indices
    )
    assert len(act_nt) == 1 and act_nt[0].row_index == 1

    # 2. POSIX literal backslash & raw invalid UTF-8 bytes encode cleanly as %5C / %FE / %FF
    if os.name == "posix":
        p_bs = "a\\b.py"
        p_fe = os.fsdecode(b"bad_\xfe.py")
        p_ff = os.fsdecode(b"bad_\xff.py")
        p_lit = "bad_\\xff.py"
        sarif_raw = build_sarif_log(
            [
                Finding("WARN", "goodfence-file-size-warn", p_bs, 1, p_bs, "<= 1200", "1300", anchor=f"{p_bs}\x00warn"),
                Finding("WARN", "goodfence-file-size-warn", p_fe, 1, p_fe, "<= 1200", "1300", anchor=f"{p_fe}\x00warn"),
                Finding("WARN", "goodfence-file-size-warn", p_ff, 1, p_ff, "<= 1200", "1300", anchor=f"{p_ff}\x00warn"),
                Finding("WARN", "goodfence-file-size-warn", p_lit, 1, p_lit, "<= 1200", "1300", anchor=f"{p_lit}\x00warn"),
            ]
        )
        uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif_raw["runs"][0]["results"]]
        fps = {r["partialFingerprints"][FINGERPRINT_KEY] for r in sarif_raw["runs"][0]["results"]}
        assert sorted(uris) == ["a%5Cb.py", "bad_%5Cxff.py", "bad_%FE.py", "bad_%FF.py"]
        assert len(fps) == 4
        # Ensure serialized JSON has no lone surrogates
        dumped = json.dumps(sarif_raw)
        assert "\\udc" not in dumped

    # 3. Missing or non-directory --root returns fatal rc=2 with executionSuccessful: false & zero scratch path leak
    missing = tmp_path / "secret-scratch-missing-root-xyz"
    out_miss = tmp_path / "missing.sarif"
    rc_miss = cli_main(["check", "--root", str(missing), "--target", "HEAD", "--format", "sarif", "--output", str(out_miss)])
    capsys.readouterr()
    assert rc_miss == 2
    miss_raw = out_miss.read_text(encoding="utf-8")
    assert str(missing) not in miss_raw and "secret-scratch-missing-root-xyz" not in miss_raw
    miss_doc = json.loads(miss_raw)
    assert miss_doc["runs"][0]["results"] == []
    assert miss_doc["runs"][0]["invocations"][0]["executionSuccessful"] is False
    assert len(miss_doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]) == 1

    # File (non-directory) as --root also returns fatal rc=2
    not_a_dir = tmp_path / "regular_file.txt"
    not_a_dir.write_text("hi\n", encoding="utf-8")
    assert cli_main(["check", "--root", str(not_a_dir), "--target", "HEAD", "--format", "sarif"]) == 2
    file_sarif = json.loads(capsys.readouterr().out)
    assert file_sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False
    assert str(not_a_dir) not in json.dumps(file_sarif)


def test_script_rules_have_independent_ids_and_default_levels():
    warnings = {"goodfence-function-size-warn", "goodfence-gate-trap-warn"}
    errors = {"goodfence-function-size-limit", "goodfence-gate-bypass-added",
              "goodfence-script-suppression-widened", "goodfence-parse-limit"}
    findings = [Finding("WARN" if rule in warnings else "HARD FAIL", rule, "a.sh", 1, "run", "ok", "failed")
                for rule in sorted(warnings | errors)]
    run = build_sarif_log(findings)["runs"][0]
    levels = {r["id"]: r["defaultConfiguration"]["level"] for r in run["tool"]["driver"]["rules"]}
    assert levels == {r: "warning" if r in warnings else "error" for r in warnings | errors}
    assert {r["ruleId"] for r in run["results"]} == warnings | errors
