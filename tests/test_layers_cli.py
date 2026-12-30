"""Directed layer CLI entry points and measurement-dependent writes."""

from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path

import pytest

from goodfence import cli, cli_full, layers
from goodfence.baseline import BASELINE_REL, VARIANTS_REL, WAIVERS_REL
from goodfence.config import CONFIG_REL
from goodfence.layer_config import format_layer_edges, parse_layer_edges
from goodfence.model import LayerKey
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_check_json

CONFIG = 'schema = 1\nmode = "team"\ntarget = "main"\nlanguages = ["py", "ts", "rust"]\n'
PY_RULE = '''
[[layers.forbid]]
id = "offline"
langs = ["python"]
from = ["worker/**"]
to_external = ["fastapi"]
waivable = true
reason = "The worker runs offline."
'''
JS_RULE = '''
[[layers.forbid]]
id = "sample-private"
langs = ["jsts"]
from = ["samples/**"]
to = ["engine/private/**"]
reason = "Samples only use public entry points."
'''
PY_EDGE = LayerKey("offline", "python", "worker/run.py", "external", "fastapi")
JS_EDGE = LayerKey("sample-private", "jsts", "samples/base.ts", "path", "engine/private/session.ts")


def _put(root: Path, path: str, text: str) -> Path:
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8")
    return file


def _cli(root: Path, verb: str, *args: str) -> int:
    return cli.main([verb, "--root", str(root), *args])


def _rows(file: Path) -> frozenset[LayerKey]:
    return parse_layer_edges(tomllib.loads(file.read_text(encoding="utf-8")).get("layer_edge", []))


def _waive(root: Path, symbol: str, *, waiver_id: str = "W-offline", expires: str = "2099-01-01") -> int:
    return _cli(root, "waive", "--id", waiver_id, "--rule", "goodfence-layer-forbidden",
                "--symbol", symbol, "--reason", "Temporary adapter", "--expires", expires)


def test_policy_only_export_adoption_and_exact_retirement(tmp_path, capsys) -> None:
    root = tmp_path / "repo"
    git_init_and_commit(root, {CONFIG_REL: CONFIG, PY_EDGE.source: "import fastapi.routing\n"})
    assert _cli(root, "init") == 0
    git_commit_all(root, "Enable legacy checks")
    git_run(root, "checkout", "-b", "adopt")
    _put(root, CONFIG_REL, CONFIG + PY_RULE)
    capsys.readouterr()
    baseline = root / BASELINE_REL
    legacy = baseline.read_text()
    assert _cli(root, "report", "--layer-baseline") == 0
    receipt = capsys.readouterr()
    assert receipt.out == format_layer_edges({PY_EDGE})
    assert receipt.err == ""
    assert baseline.read_text() == legacy
    baseline.write_text(legacy + "\n" + receipt.out)
    git_commit_all(root, "Adopt offline worker boundary")
    rc, adopted = run_check_json(root, "--ci", "--target", "main", "--langs", "py", capsys=capsys)
    assert rc == 0 and any("OWNER REVIEW REQUIRED" in notice for notice in adopted["notices"])
    git_run(root, "branch", "-f", "main", "HEAD")
    _put(root, PY_EDGE.source, "pass\n")
    _put(root, "worker/new.py", "import fastapi\n")
    assert _cli(root, "accept") == 0
    assert _rows(baseline) == set()
    capsys.readouterr()
    git_commit_all(root, "Remove old edge and add a different one")
    rc, moved = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1
    assert [(f["rule"], f["file"]) for f in moved["findings"]] == [
        ("goodfence-layer-forbidden", "worker/new.py"),
    ]


def test_init_seeds_measurement_and_accept_preserves_semantic_noop_bytes(tmp_path, capsys) -> None:
    root = tmp_path / "repo"
    _put(root, CONFIG_REL, CONFIG + PY_RULE)
    _put(root, PY_EDGE.source, "import fastapi\n")
    assert _cli(root, "init") == 0
    baseline = root / BASELINE_REL
    assert _rows(baseline) == {PY_EDGE}
    custom = ("# Reviewed\n" + baseline.read_text()).replace("\n", "\r\n").encode()
    baseline.write_bytes(custom)
    assert _cli(root, "accept") == 0
    assert baseline.read_bytes() == custom
    capsys.readouterr()
    _put(root, PY_EDGE.source, "pass\n")
    assert _cli(root, "accept") == 0
    assert _rows(baseline) == set()
    assert b"\n" not in baseline.read_bytes().replace(b"\r\n", b"")
    capsys.readouterr()
    assert _cli(root, "report", "--layer-baseline") == 0
    output = capsys.readouterr()
    assert (output.out, output.err) == ("", "")


def test_waive_checks_exact_symbol_overlap_and_preserves_unrelated_bytes(tmp_path, monkeypatch, capsys) -> None:
    root = tmp_path / "repo"
    _put(root, CONFIG_REL, CONFIG + PY_RULE)
    _put(root, PY_EDGE.source, "import fastapi\n")
    assert _cli(root, "init") == 0
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    prefix = b"schema = 1\r\n# owner note\r\n"
    waivers = root / WAIVERS_REL
    waivers.write_bytes(prefix)
    capsys.readouterr()
    assert _waive(root, PY_EDGE.canonical_json()) == 2
    assert "duplicate coverage" in capsys.readouterr().err
    assert _waive(root, "*") == 2
    assert _cli(root, "waive", "--id", "W-omitted", "--rule", "goodfence-layer-forbidden",
                "--reason", "inert in v0.6.0", "--expires", "2099-01-01") == 2
    assert waivers.read_bytes() == prefix
    another = LayerKey("offline", "python", "worker/adapter.py", "external", "fastapi")
    _put(root, another.source, "import fastapi\n")
    assert _waive(root, " " + another.canonical_json()) == 2
    assert _waive(root, another.canonical_json(), expires="2000-01-01") == 0
    assert waivers.read_bytes().startswith(prefix)
    assert b"\n" not in waivers.read_bytes().replace(b"\r\n", b"")
    assert _waive(root, another.canonical_json(), waiver_id="W-second") == 2
    capsys.readouterr()
    assert _cli(root, "report", "--layer-baseline") == 0
    assert capsys.readouterr().out == format_layer_edges({PY_EDGE})
    assert _cli(root, "accept") == 0
    assert _rows(root / BASELINE_REL) == {PY_EDGE}


@pytest.mark.parametrize("issue", ["orphan", "waiver", "unknown"])
@pytest.mark.parametrize("measure", [(), ("--detector", "goodfence/2")])
def test_migrate_preflights_before_writing_either_file(tmp_path, issue, measure, capsys) -> None:
    root = tmp_path / "repo"
    _put(root, CONFIG_REL, CONFIG + PY_RULE)
    _put(root, PY_EDGE.source, "import fastapi\n")
    baseline = _put(root, BASELINE_REL, 'schema = 1\ndetector = "goodfence/1"\n')
    variants = _put(root, VARIANTS_REL, 'schema = 1\ndetector = "goodfence/1"\n')
    if issue == "orphan":
        baseline.write_text(baseline.read_text() + format_layer_edges({
            LayerKey("gone", "python", PY_EDGE.source, "external", "fastapi"),
        }))
    elif issue == "waiver":
        _put(root, WAIVERS_REL, 'schema = 1\n[[waiver]]\nid = "W-old"\n'
             'rule = "goodfence-layer-forbidden"\nreason = "inert"\nexpires = "2099-01-01"\n')
    else:
        baseline.write_text(baseline.read_text() + "layer_edges = []\n")
    snapshot = baseline.read_bytes(), variants.read_bytes()
    assert _cli(root, "migrate", *measure) == 2
    assert capsys.readouterr().err
    assert (baseline.read_bytes(), variants.read_bytes()) == snapshot
    assert _cli(root, "report", "--layer-baseline") == 2
    assert capsys.readouterr().out == ""


def test_migrate_preserves_all_layer_kinds_and_crlf(tmp_path, capsys) -> None:
    root = tmp_path / "repo"
    _put(root, CONFIG_REL, CONFIG + PY_RULE + JS_RULE)
    _put(root, PY_EDGE.source, "import fastapi\n")
    _put(root, JS_EDGE.source, 'import "../engine/private/session";\nimport "./missing";\n')
    _put(root, JS_EDGE.target, "export const session = 1;\n")
    unresolved = LayerKey("sample-private", "jsts", JS_EDGE.source, "unresolved", '["js-import","./missing"]')
    keys = {JS_EDGE, PY_EDGE, unresolved}
    baseline = _put(root, BASELINE_REL, 'schema = 1\ndetector = "goodfence/1"\n' + format_layer_edges(keys))
    variants = _put(root, VARIANTS_REL, 'schema = 1\ndetector = "goodfence/1"\n')
    for file in (baseline, variants):
        file.write_bytes(file.read_bytes().replace(b"\n", b"\r\n"))
    for options, expected_tag in (((), "goodfence/1"), (("--detector", "goodfence/2"), "goodfence/2")):
        assert _cli(root, "migrate", *options) == 0
        assert _rows(baseline) == keys
        for file in (baseline, variants):
            assert expected_tag.encode() in file.read_bytes()
            assert b"\n" not in file.read_bytes().replace(b"\r\n", b"")
    assert "re-measured" in capsys.readouterr().out


def test_partial_report_and_omitted_language_refusal(tmp_path, capsys) -> None:
    root = tmp_path / "repo"
    _put(root, CONFIG_REL, CONFIG + PY_RULE + JS_RULE)
    _put(root, PY_EDGE.source, "import fastapi\n")
    assert _cli(root, "init") == 0
    capsys.readouterr()
    assert _cli(root, "report", "--json", "--langs", "py") == 0
    inventory = json.loads(capsys.readouterr().out)["layers"]
    assert inventory["status"] == "partial"
    assert inventory["omitted_rules"] == ["sample-private"]
    assert [rule["id"] for rule in inventory["rules"]] == ["offline"]
    for verb, opts in (("report", ("--layer-baseline",)), ("accept", ())):
        assert _cli(root, verb, *opts, "--langs", "py") == 2
        result = capsys.readouterr()
        assert result.out == "" and "sample-private" in result.err
    rc, error = run_check_json(root, "--langs", "py", capsys=capsys)
    assert rc == 2 and "jsts" in error["error"]
    rc, ok = run_check_json(root, "--langs", "py,ts", capsys=capsys)
    assert rc == 0 and ok["ok"]
    with pytest.raises(SystemExit) as exc:
        _cli(root, "report", "--json", "--layer-baseline")
    assert exc.value.code == 2 and capsys.readouterr().out == ""


def test_invalid_and_capped_inputs_cannot_export_or_seed(tmp_path, monkeypatch, capsys) -> None:
    root = tmp_path / "repo"
    _put(root, CONFIG_REL, CONFIG + PY_RULE)
    _put(root, PY_EDGE.source, "import fastapi\nif :\n")
    for verb, opts in (("report", ("--layer-baseline",)), ("init", ())):
        assert _cli(root, verb, *opts) == 1
        result = capsys.readouterr()
        assert result.out == ""
        assert "goodfence-layer-input-integrity" in result.err
    assert not (root / BASELINE_REL).exists()
    _put(root, PY_EDGE.source, "import fastapi\n")
    monkeypatch.setattr(layers, "_MAX_EDGE_SITES", 0)
    assert _cli(root, "report", "--layer-baseline") == 2
    result = capsys.readouterr()
    assert result.out == "" and "edge-site-limit" in result.err


@pytest.mark.parametrize("change", [PY_EDGE.source, "worker/new.py", CONFIG_REL, BASELINE_REL, WAIVERS_REL])
def test_accept_revalidates_measurement_and_policy_inside_lock(tmp_path, capsys, monkeypatch, change) -> None:
    root = tmp_path / "repo"
    _put(root, CONFIG_REL, CONFIG + PY_RULE)
    _put(root, PY_EDGE.source, "import fastapi\n")
    assert _cli(root, "init") == 0
    baseline = root / BASELINE_REL
    _put(root, PY_EDGE.source, "pass\n")
    before = baseline.read_bytes()
    real_rmw = cli_full.safe_rmw_repo_file

    def race(repo, rel, transform, **kwargs):
        path = repo / change
        path.write_bytes((path.read_bytes() if path.exists() else b"") + b"# concurrent edit\n")
        return real_rmw(repo, rel, transform, **kwargs)

    monkeypatch.setattr(cli_full, "safe_rmw_repo_file", race)
    assert _cli(root, "accept") == 2
    assert "changed" in capsys.readouterr().err or change == PY_EDGE.source
    assert baseline.read_bytes() == before + (b"# concurrent edit\n" if change == BASELINE_REL else b"")


@pytest.mark.parametrize("move", ["source", "target", "both"])
def test_accept_rekeys_staged_renames_and_successor_checks_persisted_row(tmp_path, capsys, move) -> None:
    root = tmp_path / "repo"
    comment = ("// " + "p" * (53 if move == "source" else 70) + "\n") * 7
    original = 'import "../engine/private/session";\n' + comment
    git_init_and_commit(root, {CONFIG_REL: CONFIG + JS_RULE, JS_EDGE.source: original,
                              JS_EDGE.target: "export const session = 1;\n", "other/legacy.py": "pass\n"})
    assert _cli(root, "init") == 0
    git_commit_all(root, "Initialize both layer data and legacy cycle maps")
    git_run(root, "checkout", "-b", "rekey")
    moved, destination = JS_EDGE.source, JS_EDGE.target
    if move in {"source", "both"}:
        moved = "samples/deep/base.ts"
        (root / moved).parent.mkdir()
        git_run(root, "mv", JS_EDGE.source, moved)
        original = original.replace("../engine", "../../engine")
    if move in {"target", "both"}:
        destination = "engine/private/relocated/session.ts"
        (root / destination).parent.mkdir()
        git_run(root, "mv", JS_EDGE.target, destination)
        original = original.replace("private/session", "private/relocated/session")
    _put(root, moved, original)
    git_run(root, "add", "--", moved)
    changes = git_run(root, "diff", "--cached", "-M90%", "--name-status").stdout
    if move == "source":
        assert changes.startswith("R091\t")
    else:
        assert f"R100\t{JS_EDGE.target}\t{destination}" in changes
    old = (root / BASELINE_REL).read_bytes()
    capsys.readouterr()
    assert _cli(root, "accept", "--target", "missing") == 2
    assert (root / BASELINE_REL).read_bytes() == old
    capsys.readouterr()
    rc, stale = run_check_json(root, "--target", "main", capsys=capsys)
    assert rc == 1 and any(f["rule"] == "goodfence-layer-debt-stale" for f in stale["findings"])
    assert _cli(root, "accept", "--target", "main") == 0
    expected = LayerKey(JS_EDGE.rule, JS_EDGE.lang, moved, JS_EDGE.kind, destination)
    assert _rows(root / BASELINE_REL) == {expected}
    assert tomllib.loads((root / BASELINE_REL).read_text())["cycles"]["python:other"] == tomllib.loads(old.decode())["cycles"]["python:other"]
    git_commit_all(root, "Persist moved layer edge")
    capsys.readouterr()
    rc, checked = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
    assert rc == 0, checked
    git_run(root, "branch", "-f", "main", "HEAD")
    _put(root, moved, "// successor edit\n" + (root / moved).read_text())
    git_commit_all(root, "Retain dependency on its new baseline key")
    rc, successor = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
    assert rc == 0, successor


def test_accept_retires_original_target_but_grants_no_permission_to_copy(tmp_path, capsys) -> None:
    root = tmp_path / "repo"
    git_init_and_commit(root, {CONFIG_REL: CONFIG + JS_RULE, JS_EDGE.source: 'import "../engine/private/session";\n',
                              JS_EDGE.target: "export const session = 1;\n"})
    assert _cli(root, "init") == 0
    git_commit_all(root, "Record original import")
    git_run(root, "checkout", "-b", "copy")
    copies = "engine/private/session-copy.ts"
    _put(root, copies, (root / JS_EDGE.target).read_text())
    _put(root, JS_EDGE.source, 'import "../engine/private/session-copy";\n')
    git_run(root, "add", "-A")
    assert _cli(root, "accept", "--target", "main") == 0
    assert _rows(root / BASELINE_REL) == set()
    capsys.readouterr()
    git_commit_all(root, "Import a copy instead of the original")
    rc, checked = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1
    assert [(f["rule"], json.loads(f["symbol"])[-1]) for f in checked["findings"]] == [
        ("goodfence-layer-forbidden", copies),
    ]
