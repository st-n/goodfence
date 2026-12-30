"""Detector migration: a clone token number is in the unit of its policy's `detector` tag and never crosses tags."""

from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
import sys
from pathlib import Path

import pytest

from goodfence.baseline import (
    BASELINE_REL, VARIANTS_REL, WAIVERS_REL, format_variants_toml, migrate_baseline_text, parse_baseline_toml, parse_variants_toml,
)
from goodfence.cli import main as cli_main
from goodfence.clones import detect_clones, evaluate_clones, migration_rows
from goodfence.config import CONFIG_REL, DEFAULT_EXCLUDE_DIRS, format_config
from goodfence.langs.registry import scan_files
from goodfence.model import DETECTOR_VERSION, LEGACY_DETECTOR, CloneFamily
from goodfence.policy import verify_local_policy_pin
from goodfence.ratchet import NON_WAIVABLE_RULES
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_check_json
from tests.test_polyglot_clones import LANG_CASES

MIG = "goodfence-detector-migration"
LIGHT = "v{i} = ((a.m{i}(b)) + (c * 2))"  # 13 AST events (goodfence/1), 18 lexemes (goodfence/2)
HEAVY = "v{i} = k{i}(g(h(a, b), c), a, b, c)"  # 25 AST events, 22 lexemes
V1 = {("sh_x", "sh_y"): 300, ("web_x", "web_y"): 288, ("ex_x", "ex_y"): 222, ("va_x", "va_y"): 200}
V2 = {("ex_x", "ex_y", "ex_z"): 348, ("web_x", "web_y"): 288, ("sh_x", "sh_y"): 264, ("ap_x", "ap_y"): 252}
ROW = '\n[[variant]]\ntokens = {}\nmembers = [{}]\nreason = "parallel"\nparity = "tests/p.py"\nsigned = "{}"\n'
EX, WEB, SH = '"pkg/x.py::ex_x", "pkg/y.py::ex_y"', '"web/x.js::web_x", "web/y.js::web_y"', '"pkg/x.py::sh_x", "pkg/y.py::sh_y"'
# As written before v0.6.0: no `detector` tag, goodfence/1 numbers.
LEGACY_VARIANTS = "schema = 1\n" + ROW.format(222, EX, "owner 2026-01-01") + ROW.format(288, WEB, "owner 2026-01-02")


def _fn(name: str, *parts: tuple[str, int, str]) -> str:
    body = [tmpl.replace("{i}", f"{tag}{i}") for tag, n, tmpl in parts for i in range(n)]
    return f"def {name}(a, b, c):\n" + "".join(f"    {line}\n" for line in body)


def _sources() -> dict[str, str]:
    files = {"pkg/z.py": _fn("ex_z", ("e", 6, LIGHT), ("u", 1, "u{i} = a"))}
    for s in "xy":
        files[f"pkg/{s}.py"] = "\n\n".join([
            _fn(f"ap_{s}", ("p", 14, LIGHT)),  # appears:  no family -> 252
            _fn(f"va_{s}", ("w", 8, HEAVY)),  # vanishes: 200 -> no family
            _fn(f"sh_{s}", ("s", 12, HEAVY)),  # shrinks:  300 -> 264
            _fn(f"ex_{s}", ("e", 6, LIGHT), ("f", 6, HEAVY)),  # expands:  (x, y) 222 -> (x, y, z) 348
        ])
        calls = "".join(f"  const v{i} = k{i}(g(h(a, b), c), a, b, c);\n" for i in range(12))
        files[f"web/{s}.js"] = f"export function web_{s}(a, b, c) {{\n{calls}  return v0;\n}}\n"  # 288 in both units
    return files


def _short(members: object) -> tuple[str, ...]:
    return tuple(m.split("::")[1] for m in members)  # type: ignore[attr-defined]


def _baseline(root: Path) -> tuple[str, dict[tuple[str, ...], int]]:
    doc, fams, err = parse_baseline_toml((root / BASELINE_REL).read_text(encoding="utf-8"))
    assert err is None and doc is not None and fams is not None, err
    return doc["detector"], {_short(f.members): f.tokens for f in fams}


def _variants(root: Path, detector: str) -> dict[tuple[str, ...], tuple[int, str]]:
    rows, err = parse_variants_toml((root / VARIANTS_REL).read_text(encoding="utf-8"), detector=detector)
    assert err is None and rows is not None, err
    return {_short(r["members"]): (r["tokens"], r.get("signed", "")) for r in rows}


def _legacy_repo(root: Path, monkeypatch, capsys, *, mode: str = "team", variants: str = LEGACY_VARIANTS) -> None:
    """Protected `main` holds a `goodfence/1` policy; a clean `feat` branch is checked out."""
    git_init_and_commit(root, {**_sources(), CONFIG_REL: format_config(mode=mode, target="main")})
    assert cli_main(["init", "--root", str(root)]) == 0
    baseline = root / BASELINE_REL
    baseline.write_text(baseline.read_text(encoding="utf-8").replace(DETECTOR_VERSION, LEGACY_DETECTOR), encoding="utf-8")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert cli_main(["init", "--root", str(root), "--force"]) == 0  # keeps the tag and measures in it
    (root / VARIANTS_REL).write_text(variants, encoding="utf-8")
    if mode == "local":
        assert cli_main(["policy", "accept", "--root", str(root)]) == 0
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    git_commit_all(root, "goodfence/1 policy")
    git_run(root, "checkout", "-b", "feat")
    capsys.readouterr()


def _check(root: Path, capsys) -> tuple[int, set[str], str]:
    capsys.readouterr()
    rc, data = run_check_json(root, "--target", "main", capsys=capsys)
    return rc, {f["rule"] for f in data["findings"] if f["severity"] == "HARD FAIL"}, "\n".join(data["notices"])


def _edit(root: Path, rel: str, old: str, new: str) -> None:
    text = (root / rel).read_text(encoding="utf-8")
    assert old in text, (rel, old)
    (root / rel).write_text(text.replace(old, new), encoding="utf-8")


def _migrate_and_sign(root: Path, capsys) -> str:
    assert cli_main(["migrate", "--root", str(root), "--detector", DETECTOR_VERSION]) == 0
    _edit(root, VARIANTS_REL, 'signed = ""', 'signed = "owner 2026-12-10"')
    capsys.readouterr()
    return git_commit_all(root, "re-measure in goodfence/2")


def test_goodfence_1_weights_reproduce_the_released_detector() -> None:
    files = {rel: initial + suffix for _, rel, initial, suffix in LANG_CASES}
    functions = sorted(scan_files(files).functions, key=lambda fn: fn.fn_id)
    families = sorted(detect_clones(functions, detector=LEGACY_DETECTOR), key=lambda family: family.id)
    legacy = [replace(fn, stmts=tuple(replace(s, token_count=len(s.norm_tokens)) for s in fn.stmts)) for fn in functions if fn.lang == "python"]
    assert legacy and all(sum(s.token_count for s in fn.stmts) < fn.body_tokens for fn in legacy)  # the units differ here
    functions = [replace(fn, body_tokens=sum(s.token_count for s in fn.stmts)) for fn in legacy] + [fn for fn in functions if fn.lang != "python"]
    payload = {
        "functions": [{k: v for k, v in asdict(fn).items() if k != "line"} for fn in sorted(functions, key=lambda fn: fn.fn_id)],
        "families": [{k: v for k, v in asdict(family).items() if k != "site"} for family in families],
    }
    canonical = json.dumps(payload, default=bytes.hex, sort_keys=True, separators=(",", ":")).encode("ascii")
    # The polyglot golden digest as computed by v0.5.1 (4218eef): `goodfence/1` is still measured exactly.
    assert hashlib.sha256(canonical).hexdigest() == "1de83315975fdf0b4ef9594c782e88dd79eead2a593a101ee71b64bb65473a1c"


def test_init_accept_and_report_keep_the_unit_of_an_existing_policy(tmp_path, monkeypatch, capsys) -> None:
    fresh, legacy = tmp_path / "fresh", tmp_path / "legacy"
    git_init_and_commit(fresh, {**_sources(), CONFIG_REL: format_config(mode="team", target="main")})
    assert cli_main(["init", "--root", str(fresh)]) == 0
    assert _baseline(fresh) == (DETECTOR_VERSION, V2)
    assert f'detector = "{DETECTOR_VERSION}"' in (fresh / VARIANTS_REL).read_text(encoding="utf-8")
    assert _variants(fresh, DETECTOR_VERSION) == {}

    _legacy_repo(legacy, monkeypatch, capsys)
    assert _baseline(legacy) == (LEGACY_DETECTOR, V1)  # `init --force` did not turn goodfence/1 into goodfence/2
    assert _check(legacy, capsys)[0] == 0
    assert cli_main(["accept", "--root", str(legacy)]) == 0
    assert _baseline(legacy) == (LEGACY_DETECTOR, V1)  # tightened in its own unit: 300 is not "shrunk" to 264
    assert cli_main(["migrate", "--root", str(legacy)]) == 0  # canonicalizing is not a re-measure
    assert _baseline(legacy) == (LEGACY_DETECTOR, V1)
    capsys.readouterr()
    assert cli_main(["report", "--root", str(legacy), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["detector"] == LEGACY_DETECTOR
    assert {_short(f["members"]): f["tokens"] for f in report["clone_families"]} == V1
    with pytest.raises(SystemExit):  # the tag only moves forward: there is no way to ask for goodfence/1
        cli_main(["migrate", "--root", str(legacy), "--detector", LEGACY_DETECTOR])


def test_migration_pr_is_an_exact_re_measure_and_the_owner_sees_every_transition(tmp_path, monkeypatch, capsys) -> None:
    root = tmp_path / "repo"
    _legacy_repo(root, monkeypatch, capsys)
    assert cli_main(["migrate", "--root", str(root), "--detector", DETECTOR_VERSION]) == 0  # team mode: CI is the reviewer
    out = capsys.readouterr().out
    # A baseline row stays while its family is live; a family a variant row contains needs none.
    assert _baseline(root) == (DETECTOR_VERSION, {k: V2[k] for k in (("web_x", "web_y"), ("sh_x", "sh_y"), ("ap_x", "ap_y"))})
    # The 2-member variant grew to the 3-member family it now matches and lost its signature; the untouched row kept its own.
    assert _variants(root, DETECTOR_VERSION) == {("ex_x", "ex_y", "ex_z"): (348, ""), ("web_x", "web_y"): (288, "owner 2026-01-02")}
    assert "re-sign the unsigned rows" in out
    git_commit_all(root, "re-measure, unsigned")
    rc, rules, _ = _check(root, capsys)
    assert rc == 1 and rules == {"goodfence-variant-stale", "goodfence-clone-new"}  # nobody signed the changed row yet

    _edit(root, VARIANTS_REL, 'signed = ""', 'signed = "owner 2026-12-10"')
    git_commit_all(root, "owner re-signs")
    rc, rules, notices = _check(root, capsys)
    assert rc == 0 and not rules, (rules, notices)
    for transition in (
        "baseline detector changed (goodfence/1 -> goodfence/2)",
        "re-measured (300 goodfence/1 tokens -> 264 goodfence/2 tokens)",  # shrinks
        "appears under goodfence/2 (252 tokens, 2 fns)",
        "vanishes under goodfence/2 (was 200 goodfence/1 tokens)",
        "vanishes under goodfence/2 (was 222 goodfence/1 tokens)",  # the (x, y) family is now (x, y, z) ...
        "modified variant (`pkg/x.py::ex_x` +2: 348 goodfence/2 tokens)",  # ... under its variant row
        "retired variant (`pkg/x.py::ex_x` +1: 222 goodfence/1 tokens)",
    ):
        assert transition in notices and transition in out, transition
    assert notices.count("[OWNER REVIEW REQUIRED]") == 7 and "web" not in notices  # 288 == 288: nothing to review

    (root / "pkg/new.py").write_text("def new():\n    return 1\n", encoding="utf-8")
    git_commit_all(root, "and a code change")
    assert _check(root, capsys)[1] == {"goodfence-policy-mixed", "goodfence-variant-unsigned-new"}  # a re-measure is a policy-only PR


def test_migration_pr_cannot_loosen_smuggle_or_go_back(tmp_path, monkeypatch, capsys) -> None:
    root = tmp_path / "repo"
    _legacy_repo(root, monkeypatch, capsys)
    good = _migrate_and_sign(root, capsys)
    assert _check(root, capsys)[0] == 0
    waiver = 'schema = 1\n\n[[waiver]]\nid = "W1"\nrule = "{}"\nsymbol = "*"\nreason = "r"\nexpires = "2099-01-01"\n'
    sh_row, ex3 = "tokens = 264", '"pkg/x.py::ex_x", "pkg/y.py::ex_y", "pkg/z.py::ex_z"'
    assert MIG in NON_WAIVABLE_RULES

    def attempt(**edits: tuple[str, str] | str) -> set[str]:
        git_run(root, "checkout", "--detach", good)
        for rel, change in edits.items():
            rel = {"baseline": BASELINE_REL, "variants": VARIANTS_REL, "waivers": WAIVERS_REL}[rel]
            if isinstance(change, str):
                (root / rel).write_text(change, encoding="utf-8")
            else:
                _edit(root, rel, *change)
        git_commit_all(root, "attempt")
        rc, rules, _ = _check(root, capsys)
        assert rc == 1, rules
        return rules

    # W2-PA1: pad a cap in the same PR and waive every clone rule: the re-measure check runs outside waivers.
    assert attempt(baseline=(sh_row, "tokens = 99999"), waivers=waiver.format("goodfence-clone-grown")) == {MIG}
    assert attempt(baseline=(sh_row, "tokens = 99999"), waivers=waiver.format(MIG)) == {MIG, "goodfence-baseline-invalid"}
    assert attempt(baseline=(sh_row, "tokens = 263")) == {MIG, "goodfence-clone-grown"}  # exact means exact, both ways
    # W2-PA3: a variant row that is not the re-measure of a target variant, with a live-exact token count.
    row = ROW.format(264, SH, "owner 2026-12-10")
    assert attempt(variants=((root / VARIANTS_REL).read_text(encoding="utf-8") + row)) == {MIG}
    # S7: the 2-member row kept as-is cannot stand in for the 3-member family, at either unit's number.
    assert attempt(variants=(ex3, EX)) == {MIG, "goodfence-clone-new"}
    assert attempt(variants=(f"tokens = 348\nmembers = [{ex3}]", f"tokens = 222\nmembers = [{EX}]")) == {MIG, "goodfence-clone-new", "goodfence-clone-grown"}
    assert attempt(variants=("tokens = 348", "tokens = 999")) == {MIG}
    # S6: once on goodfence/2 there is no PR back to goodfence/1, even as the exact re-measure a forward one must be.
    git_run(root, "checkout", "main")
    git_run(root, "merge", "--ff-only", good)
    git_run(root, "checkout", "-B", "feat")
    _, old_bl, _ = parse_baseline_toml((root / BASELINE_REL).read_text(encoding="utf-8"))
    old_vars, _ = parse_variants_toml((root / VARIANTS_REL).read_text(encoding="utf-8"))
    legacy_fams = detect_clones(scan_files(_sources()).functions, detector=LEGACY_DETECTOR)
    new_bl, new_vars = migration_rows(legacy_fams, old_bl, old_vars)
    text, _, err = migrate_baseline_text(
        (root / BASELINE_REL).read_text(encoding="utf-8"), warn_lines=1, hard_fail_lines=2, remeasured=(LEGACY_DETECTOR, new_bl),
    )
    assert err is None and {_short(f.members): f.tokens for f in new_bl} == {k: V1[k] for k in (("sh_x", "sh_y"), ("web_x", "web_y"), ("va_x", "va_y"))}
    (root / BASELINE_REL).write_text(text, encoding="utf-8")
    (root / VARIANTS_REL).write_text(format_variants_toml([{**v, "signed": "owner"} for v in new_vars], LEGACY_DETECTOR), encoding="utf-8")
    git_commit_all(root, "back to goodfence/1")
    rc, rules, _ = _check(root, capsys)
    assert rc == 1 and rules == {MIG}


def test_repair_cannot_skip_the_check_and_an_expired_waiver_cannot_block_it(tmp_path, monkeypatch, capsys) -> None:
    broken, expired = tmp_path / "broken", tmp_path / "expired"
    _legacy_repo(broken, monkeypatch, capsys)
    git_run(broken, "checkout", "main")
    (broken / WAIVERS_REL).write_text("not = [toml\n", encoding="utf-8")
    git_commit_all(broken, "main: invalid policy")
    git_run(broken, "checkout", "-B", "feat")
    (broken / WAIVERS_REL).write_text("schema = 1\n", encoding="utf-8")
    _migrate_and_sign(broken, capsys)
    rc, rules, notices = _check(broken, capsys)
    assert rc == 0 and "policy-only repair of invalid target policy" in notices
    assert "baseline detector changed (goodfence/1 -> goodfence/2)" in notices
    # W2-PA5: "repairing" the target is not a way to change the tag with padded numbers.
    _edit(broken, BASELINE_REL, "tokens = 264", "tokens = 99999")
    git_commit_all(broken, "repair + pad")
    rc, rules, _ = _check(broken, capsys)
    assert rc == 1 and rules == {MIG}

    _legacy_repo(expired, monkeypatch, capsys)
    git_run(expired, "checkout", "main")
    (expired / WAIVERS_REL).write_text(
        'schema = 1\n\n[[waiver]]\nid = "W-OLD"\nrule = "goodfence-suppression-grown"\nreason = "old"\nexpires = "2020-01-01"\n',
        encoding="utf-8",
    )
    git_commit_all(expired, "main: expired waiver")
    git_run(expired, "checkout", "-B", "feat")
    assert _check(expired, capsys)[1] == {"goodfence-waiver-expired"}
    _migrate_and_sign(expired, capsys)
    assert _check(expired, capsys)[1] == {"goodfence-waiver-expired"}  # still the only problem: no migration finding
    (expired / WAIVERS_REL).write_text("schema = 1\n", encoding="utf-8")
    git_commit_all(expired, "delete the expired waiver")
    rc, rules, notices = _check(expired, capsys)
    assert rc == 0 and not rules and "baseline detector changed" in notices  # the old-unit check never reads waivers


def test_local_mode_migration_is_an_owner_act_and_repins_both_files(tmp_path, monkeypatch, capsys) -> None:
    root = tmp_path / "repo"
    _legacy_repo(root, monkeypatch, capsys, mode="local")
    before = {rel: (root / rel).read_bytes() for rel in (BASELINE_REL, VARIANTS_REL)}
    assert cli_main(["migrate", "--root", str(root), "--detector", DETECTOR_VERSION]) == 2  # W2-PA2: no TTY, no unit switch
    assert "requires an interactive TTY" in capsys.readouterr().err
    assert before == {rel: (root / rel).read_bytes() for rel in before} and not verify_local_policy_pin(root)

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert cli_main(["migrate", "--root", str(root), "--detector", DETECTOR_VERSION]) == 0
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert _baseline(root)[0] == DETECTOR_VERSION
    assert _variants(root, DETECTOR_VERSION) == {("ex_x", "ex_y", "ex_z"): (348, ""), ("web_x", "web_y"): (288, "owner 2026-01-02")}
    assert not verify_local_policy_pin(root)  # baseline.toml and variants.toml were re-pinned together
    capsys.readouterr()
    assert cli_main(["policy", "status", "--root", str(root)]) == 0
    assert cli_main(["migrate", "--root", str(root), "--detector", DETECTOR_VERSION]) == 0  # already there: nothing to do
    assert "already at `goodfence/2`" in capsys.readouterr().out
    _edit(root, VARIANTS_REL, 'signed = ""', 'signed = "agent"')  # an agent "re-signing" is a pin drift
    assert _check(root, capsys)[1] == {"goodfence-policy-drift"}


def test_variant_add_writes_the_unit_and_a_mismatched_file_is_invalid(tmp_path, monkeypatch, capsys) -> None:
    fresh, legacy = tmp_path / "fresh", tmp_path / "legacy"
    add = ["variant", "add", "--tokens", "264", "--members", "pkg/x.py::sh_x,pkg/y.py::sh_y", "--reason", "r", "--parity", "p", "--signed", "owner"]
    git_init_and_commit(fresh, {**_sources(), CONFIG_REL: format_config(mode="team", target="main")})
    assert cli_main(["init", "--root", str(fresh)]) == 0
    git_commit_all(fresh, "goodfence/2 policy")
    git_run(fresh, "checkout", "-b", "feat")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    for empty in (None, "", "schema = 1\n"):  # the init template, an empty file, a pre-v0.6.0 empty file
        if empty is not None:
            (fresh / VARIANTS_REL).write_text(empty, encoding="utf-8")
        assert cli_main([*add, "--root", str(fresh)]) == 0
        assert _variants(fresh, DETECTOR_VERSION) == {("sh_x", "sh_y"): (264, "owner")}  # S1: valid against a goodfence/2 baseline
        assert f'detector = "{DETECTOR_VERSION}"' in (fresh / VARIANTS_REL).read_text(encoding="utf-8")
    git_commit_all(fresh, "owner adds a variant")
    rc, rules, notices = _check(fresh, capsys)
    assert rc == 0 and "added, duplicated, or modified variant" in notices

    for mismatched in (f'schema = 1\ndetector = "{LEGACY_DETECTOR}"\n', "schema = 1\n" + ROW.format(300, SH, "owner")):
        (fresh / VARIANTS_REL).write_text(mismatched, encoding="utf-8")  # an explicit tag with no rows; untagged rows
        assert parse_variants_toml(mismatched, detector=DETECTOR_VERSION)[1] and not parse_variants_toml(mismatched, detector=LEGACY_DETECTOR)[1]
        assert cli_main([*add, "--root", str(fresh)]) == 2
        assert (fresh / VARIANTS_REL).read_text(encoding="utf-8") == mismatched
        git_commit_all(fresh, "mismatched variants.toml")
        assert _check(fresh, capsys)[1] == {"goodfence-baseline-invalid"}
    assert parse_variants_toml('schema = 1\ndetector = "goodfence/9"\n')[1] and parse_variants_toml("schema = 1\ndetector = [1]\n")[1]

    _legacy_repo(legacy, monkeypatch, capsys, variants="schema = 1\n")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert cli_main([*add, "--root", str(legacy)]) == 0
    assert f'detector = "{LEGACY_DETECTOR}"' in (legacy / VARIANTS_REL).read_text(encoding="utf-8")
    assert _variants(legacy, LEGACY_DETECTOR) == {("sh_x", "sh_y"): (264, "owner")}


def test_numbers_are_written_only_from_a_whole_clean_measurement(tmp_path, monkeypatch, capsys) -> None:
    root = tmp_path / "repo"
    _legacy_repo(root, monkeypatch, capsys)
    before = {rel: (root / rel).read_bytes() for rel in (BASELINE_REL, VARIANTS_REL)}
    (root / "pkg/skew.py").write_text("def broken(:\n", encoding="utf-8")  # S5: e.g. syntax newer than this interpreter
    assert cli_main(["accept", "--root", str(root)]) == 1
    assert cli_main(["migrate", "--root", str(root), "--detector", DETECTOR_VERSION]) == 2
    assert capsys.readouterr().err.count("refuses a partial measurement: 1 file(s) did not parse") == 2
    (root / "pkg/skew.py").unlink()

    _edit(root, BASELINE_REL, "tokens = 300", "tokens = 250")  # the code exceeds the old policy in the old unit
    assert cli_main(["migrate", "--root", str(root), "--detector", DETECTOR_VERSION]) == 1
    err = capsys.readouterr().err
    assert MIG in err and "not clean under goodfence/1" in err
    _edit(root, BASELINE_REL, "tokens = 250", "tokens = 300")
    assert before == {rel: (root / rel).read_bytes() for rel in before}  # every refusal wrote nothing


def test_bootstrap_policy_must_be_in_the_current_unit(tmp_path, capsys) -> None:
    root = tmp_path / "repo"
    git_init_and_commit(root, {"pkg/a.py": "def f():\n    return 1\n"})
    git_run(root, "checkout", "-b", "feat")
    (root / ".goodfence").mkdir()
    (root / CONFIG_REL).write_text(format_config(mode="team", target="main"), encoding="utf-8")
    assert cli_main(["init", "--root", str(root)]) == 0
    git_commit_all(root, "bootstrap")
    assert _check(root, capsys)[0] == 0
    _edit(root, BASELINE_REL, DETECTOR_VERSION, LEGACY_DETECTOR)  # no Python clones: the numbers are equal in both units
    _edit(root, VARIANTS_REL, DETECTOR_VERSION, LEGACY_DETECTOR)
    git_commit_all(root, "bootstrap in the legacy unit")
    assert _check(root, capsys)[1] == {"goodfence-bootstrap-inconsistent"}


def test_migration_checks_old_unit_under_target_scan_config(tmp_path, monkeypatch, capsys) -> None:
    root = tmp_path / "repo"
    _legacy_repo(root, monkeypatch, capsys)
    git_run(root, "checkout", "main")
    _edit(root, BASELINE_REL, "tokens = 300", "tokens = 250")
    git_commit_all(root, "target policy with a clone over its cap")
    git_run(root, "checkout", "-B", "feat")
    (root / CONFIG_REL).write_text(
        format_config(mode="team", target="main", exclude_dirs=(*DEFAULT_EXCLUDE_DIRS, "pkg")), encoding="utf-8",
    )
    assert cli_main(["migrate", "--root", str(root), "--detector", DETECTOR_VERSION]) == 0
    git_commit_all(root, "exclude package and re-measure")
    assert _check(root, capsys)[:2] == (1, {MIG})


def test_migration_rows_closure_makes_coverage_and_cap_agree() -> None:
    def fam(tokens: int, *members: str) -> CloneFamily:
        return CloneFamily("cf-" + "".join(members), tokens, members)

    def row(tokens: int, *members: str) -> dict[str, object]:
        return {"tokens": tokens, "members": list(members), "reason": "r", "parity": "p", "signed": "owner"}

    fams = [fam(300, "a", "b", "c"), fam(250, "b", "c", "d"), fam(240, "k", "l"), fam(220, "p", "q"), fam(210, "y", "z")]
    old_bl = [fam(999, "p", "q"), fam(999, "gone", "too"), fam(999, "l", "k")]
    old_vars = [row(200, "b", "a"), row(100, "c", "d"), row(240, "l", "k"), row(50, "m", "n"), row(230, "p", "q", "r")]
    baseline, variants = migration_rows(fams, old_bl, old_vars)
    assert variants == [
        # (a, b) and (c, d) both close over (a, b, c) + (b, c, d), which share two: one row, unsigned, summing both.
        {**row(550, "a", "b", "c", "d"), "signed": ""},
        row(240, "l", "k"),  # nothing changed: byte-identical row, member order and signature kept
        {**row(220, "p", "q", "r"), "signed": ""},  # same members, new number: unsigned
    ]  # (m, n) matches nothing live: retired
    assert baseline == [fam(240, "k", "l"), fam(220, "p", "q"), fam(210, "y", "z")]  # live rows stay, uncovered families get one
    signed = [{**v, "signed": "owner"} for v in variants]
    assert evaluate_clones(fams, baseline, signed, enforce_variant_authority=False) == ([], {})
    assert migration_rows(fams, baseline, signed) == (baseline, signed)  # a fixpoint
