"""Layer inventory, findings, SARIF identity, and released feature-off output."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from goodfence import __version__, cli, layers
from goodfence.baseline import BASELINE_REL, VARIANTS_REL, WAIVERS_REL
from goodfence.config import CONFIG_REL
from goodfence.layer_config import format_layer_edges
from goodfence.model import LayerKey
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_check_json
from tests.test_layers_cli import CONFIG, PY_EDGE, PY_RULE, _cli, _put, _waive

SAMPLE_SOURCE = "samples/café #?.ts"
INTERNAL = "engine/private/session.ts"
KEY = ["sample-private", "jsts", SAMPLE_SOURCE, "path", INTERNAL]
SAMPLE_RULE = '''
[[layers.forbid]]
id = "sample-private"
langs = ["jsts"]
from = ["samples/**"]
to = ["engine/private/**"]
reason = "Use the published SDK."
'''
ZERO_SOURCE_RULE = '''
[[layers.forbid]]
id = "zero-source"
langs = ["jsts"]
from = ["unused/**"]
to = ["engine/private/**"]
reason = "Catch future imports."
'''
TAGGED_CONFIG = '''schema = 1
mode = "team"
target = "origin/main"
languages = "auto"
exclude_dirs = [".git", "target", "build", "dist", "out", "third_party", "vendor", "node_modules", ".venv", "venv", "__pycache__", ".next", ".build", ".gradle", "Pods", "DerivedData", "obj", "external"]
generated_globs = ["**/*.pb.h", "**/*.pb.cc", "**/*_pb2.py", "**/*.g.cs", "**/*.min.js", "**/build/generated/**"]
vendor_globs = []

[size]
warn_lines = 1200
fail_lines = 2500

[cycles]
gate = ["python", "rust", "jsts"]
'''


def _layer_sarif(root, capsys):
    assert _cli(root, "check", "--format", "sarif") == 1
    out = json.loads(capsys.readouterr().out)
    assert out["version"] == "2.1.0"
    return {result["ruleId"]: result for result in out["runs"][0]["results"]
            if result["ruleId"].startswith("goodfence-layer-")}


def _assert_sarif(result, rule, key, uri, line):
    anchor = json.dumps(key, ensure_ascii=True, separators=(",", ":"))
    expected_fp = hashlib.sha256(f"goodfence-fp/1\0{rule}\0{anchor}".encode()).hexdigest()
    assert result["ruleId"] == rule
    assert result["level"] == "error"
    assert result["locations"] == [{"physicalLocation": {
        "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
        "region": {"startLine": line},
    }}]
    assert result["partialFingerprints"] == {"goodfence/v1": expected_fp}


def test_check_and_sarif_identify_all_four_layer_rules(tmp_path, capsys) -> None:
    root = tmp_path / "repo"
    _put(root, CONFIG_REL, CONFIG + SAMPLE_RULE + PY_RULE)
    _put(root, INTERNAL, "export const session = 1;\n")
    _put(root, SAMPLE_SOURCE, "// sample\n")
    assert _cli(root, "init") == 0
    baseline = root / BASELINE_REL
    header = baseline.read_text()
    baseline.write_text(header + "\n" + format_layer_edges({PY_EDGE}))
    row_line = header.count("\n") + 2
    source = '// sample\nimport "../engine/private/session";\nimport "./missing";\n'
    _put(root, SAMPLE_SOURCE, source)
    capsys.readouterr()

    rc, payload = run_check_json(root, capsys=capsys)
    assert rc == 1 and payload["hard_fail"] == 3
    forbidden = "goodfence-layer-forbidden"
    unresolved = "goodfence-layer-unresolved"
    stale = "goodfence-layer-debt-stale"
    integrity = "goodfence-layer-input-integrity"
    unresolved_key = KEY[:3] + ["unresolved", '["js-import","./missing"]']
    expected = {
        forbidden: (KEY, SAMPLE_SOURCE, 2, "absent", "present"),
        unresolved: (unresolved_key, SAMPLE_SOURCE, 3, "resolved", "unresolved"),
        stale: (PY_EDGE.as_tuple(), BASELINE_REL, row_line, "present", "absent"),
    }
    assert {f["rule"] for f in payload["findings"] if f["severity"] == "HARD FAIL"} == set(expected)
    for finding in payload["findings"]:
        if finding["rule"] not in expected:
            continue
        key, file, line, before, after = expected[finding["rule"]]
        assert finding == {
            "severity": "HARD FAIL", "rule": finding["rule"], "file": file, "line": line,
            "symbol": json.dumps(key, ensure_ascii=True, separators=(",", ":")),
            "expected": before, "actual": after, "detail": finding["detail"],
        }
        assert finding["detail"]
    assert "Run goodfence accept" in next(f["detail"] for f in payload["findings"] if f["rule"] == stale)
    results = _layer_sarif(root, capsys)
    source_uri = "samples/caf%C3%A9%20%23%3F.ts"
    _assert_sarif(results[forbidden], forbidden, KEY, source_uri, 2)
    _assert_sarif(results[unresolved], unresolved, unresolved_key, source_uri, 3)
    _assert_sarif(results[stale], stale, PY_EDGE.as_tuple(), BASELINE_REL, row_line)

    _put(root, CONFIG_REL, CONFIG + SAMPLE_RULE.replace("Use the published SDK.", "Use the stable SDK.") + PY_RULE)
    _put(root, SAMPLE_SOURCE, 'import\n "../engine/private/session";\n' + source)
    second = _layer_sarif(root, capsys)[forbidden]
    _assert_sarif(second, forbidden, KEY, source_uri, 1)
    assert "Use the stable SDK." in second["message"]["text"]

    assert _cli(root, "report", "--json") == 0
    rules = json.loads(capsys.readouterr().out)["layers"]["rules"]
    assert rules[0]["stale_keys"] == [list(PY_EDGE.as_tuple())]
    edge = next(edge for edge in rules[1]["edges"] if edge["key"] == KEY)
    assert [site["line"] for site in edge["sites"]] == [1, 4]

    _put(root, PY_EDGE.source, "\nif :\n")
    issue = ["offline", "python", PY_EDGE.source, "python-syntax"]
    results = _layer_sarif(root, capsys)
    assert set(results) == {integrity}
    _assert_sarif(results[integrity], integrity, issue, PY_EDGE.source, 2)
    assert _cli(root, "report", "--json") == 1
    report = json.loads(capsys.readouterr().out)["layers"]
    assert report["status"] == "invalid"
    assert [(f["rule"], f["symbol"], f["line"]) for f in report["integrity"]] == [
        (integrity, json.dumps(issue, separators=(",", ":")), 2),
    ]


def test_report_exact_schema_and_coverage_for_all_sites(tmp_path, capsys, monkeypatch) -> None:
    root = tmp_path / "repo"
    _put(root, CONFIG_REL, CONFIG + PY_RULE + ZERO_SOURCE_RULE)
    _put(root, INTERNAL, "")
    _put(root, PY_EDGE.source, "import fastapi; import fastapi\n")
    assert _cli(root, "init") == 0
    adapter = LayerKey("offline", "python", "worker/adapter.py", "external", "fastapi")
    _put(root, adapter.source, "import fastapi\n")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    assert _waive(root, adapter.canonical_json()) == 0
    new = LayerKey("offline", "python", "worker/new.py", "external", "fastapi")
    _put(root, new.source, "import fastapi\nimport harmless\n")
    capsys.readouterr()
    assert _cli(root, "report", "--json") == 0
    report = json.loads(capsys.readouterr().out)
    assert "unresolved_edges" in report

    def edge(key, coverage, offsets):
        return {
            "key": list(key.as_tuple()), "coverage": coverage,
            "sites": [{"file": key.source, "line": 1, "offset": off, "form": "py-import",
                       "provenance": "python-import-name"} for off in offsets],
        }

    assert report["layers"] == {
        "status": "complete", "omitted_rules": [], "integrity": [],
        "rules": [
            {"id": "offline", "source_count": 3, "reference_count": 5, "unresolved_reference_count": 0,
             "owners_seen": [["external", "fastapi"], ["external", "harmless"]], "unmatched_selectors": [],
             "excluded_owners": [], "uncovered_files": [],
             "edges": [edge(adapter, "waiver", [0]), edge(new, "new", [0]), edge(PY_EDGE, "baseline", [0, 16])],
             "stale_keys": []},
            {"id": "zero-source", "source_count": 0, "reference_count": 0, "unresolved_reference_count": 0,
             "owners_seen": [], "unmatched_selectors": ["unused/**"], "excluded_owners": [],
             "uncovered_files": [], "edges": [], "stale_keys": []},
        ],
    }


def test_metadata_only_change_reports_unchanged_alias_site_and_excluded_owner(tmp_path, capsys) -> None:
    root = tmp_path / "repo"
    cfg = CONFIG + SAMPLE_RULE.replace("engine/private", "vendor/private")
    source = "samples/demo.ts"
    path = "samples/tsconfig.json"
    git_init_and_commit(root, {CONFIG_REL: cfg, source: '\n' * 6 + 'import "@app/x";\n',
                              path: '{"compilerOptions":{"paths":{"@app/*":["../public/*"]}}}',
                              "public/x.ts": "", "vendor/private/x.ts": ""})
    assert _cli(root, "init") == 0
    git_commit_all(root, "Record the initially permitted alias")
    git_run(root, "checkout", "-b", "redirect")
    _put(root, path, (root / path).read_text().replace("../public", "../vendor/private"))
    git_commit_all(root, "Redirect only the alias metadata")
    capsys.readouterr()
    rc, checked = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1
    assert [(f["rule"], f["file"], f["line"]) for f in checked["findings"]] == [
        ("goodfence-layer-forbidden", source, 7),
    ]
    _put(root, CONFIG_REL, CONFIG + SAMPLE_RULE + ZERO_SOURCE_RULE)
    _put(root, INTERNAL, "")
    assert _cli(root, "report", "--json") == 0
    rule = json.loads(capsys.readouterr().out)["layers"]["rules"][0]
    assert rule["owners_seen"] == [["excluded_path", "vendor/private/x.ts"]]
    assert rule["excluded_owners"] == ["vendor/private/x.ts"]
    assert rule["edges"] == []
    assert _cli(root, "report") == 0
    text = capsys.readouterr().out
    assert "zero-source: 0 sources" in text
    assert "to selector engine/private/** matched files" in text
    assert "Resolver encountered: excluded_path vendor/private/x.ts" in text


def _legacy_outputs(root, detector, capture):
    """Named raw outputs from a v0.6.0 feature-off fixture, for hashing as shipped."""
    git_init_and_commit(root, {CONFIG_REL: TAGGED_CONFIG, "pkg/__init__.py": "",
                              "pkg/m.py": "def f():\n    return 1\n"})
    outputs = {}

    def run(label, command, *args):
        code = _cli(root, command, *args)
        std = capture()
        outputs[label] = (code, std.out, std.err)

    run("init", "init")
    for rel in (BASELINE_REL, VARIANTS_REL):
        path = root / rel
        path.write_bytes(path.read_bytes().replace(b"goodfence/2", detector.encode()))
    git_commit_all(root, "Create released baseline")
    git_run(root, "checkout", "-b", "legacy")
    git_run(root, "mv", "--", "pkg/m.py", "pkg/renamed.py")
    _put(root, "tests/test_example.py", 'import pytest\n@pytest.mark.skip(reason="test")\ndef test_example():\n    pass\n')
    git_commit_all(root, "Rename a legacy module and add a skipped test")
    options = ("--ci", "--target", "main", "--as-of", "2026-12-11")
    run("check-json", "check", "--json", *options)
    run("check-sarif", "check", "--format", "sarif", *options)
    outputs["check-sarif"] = tuple(item.replace(f'"version": "{__version__}"', '"version": "RELEASE"')
                                   if isinstance(item, str) else item for item in outputs["check-sarif"])
    run("check-text", "check", *options)
    run("report-json", "report", "--json")
    run("report-text", "report")
    run("migrate", "migrate")
    run("accept", "accept")
    outputs["policy-bytes"] = [(root / p).read_bytes().hex() for p in (CONFIG_REL, BASELINE_REL, VARIANTS_REL, WAIVERS_REL)]
    return outputs


@pytest.mark.parametrize(("detector", "golden"), [
    ("goodfence/1", "7231333a28f16927e5a5bc72c2b6b11ba0666dfd538983e0704b08a7cbf277f1"),
    ("goodfence/2", "6b49ad822270dd2a426a1bbb51d6283c33adb01d68fb39ac9b6474d950fb50f4"),
])
def test_feature_off_matches_tagged_bytes(tmp_path, capsys, monkeypatch, detector, golden) -> None:
    def no_layer_collector(*args, **kwargs):
        raise AssertionError("feature-off scan allocated a layer collector")

    monkeypatch.setattr(layers, "LayerCollector", no_layer_collector)
    outputs = _legacy_outputs(tmp_path / "repo", detector, capsys.readouterr)
    assert "layers" not in json.loads(outputs["report-json"][1])
    assert outputs["check-json"][0] == 1
    assert hashlib.sha256(json.dumps(outputs, sort_keys=True).encode()).hexdigest() == golden


def test_hook_pre_push_help_exits_zero(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["hook", "pre-push", "--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "usage: goodfence hook pre-push" in out
    assert "--head" in out
