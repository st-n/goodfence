"""Directed-layer permission, prospective-tree, and rename witnesses."""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import replace
from pathlib import Path

import pytest

from goodfence import policy, policy_rename
from goodfence.baseline import BASELINE_REL, VARIANTS_REL, WAIVERS_REL, cycle_summaries_to_dict, format_baseline_toml
from goodfence.clones import detect_clones
from goodfence.config import CONFIG_REL, GoodfenceConfig, format_config, toml_str
from goodfence.cycles import compute_all_cycles
from goodfence.layer_config import (
    LAYER_RULE_FORBIDDEN as FORBIDDEN,
    LAYER_RULE_INTEGRITY as INTEGRITY,
    LAYER_RULE_STALE as STALE,
    LAYER_RULE_UNRESOLVED as UNRESOLVED,
    compact_json,
    format_layer_edges,
)
from goodfence.langs.registry import scan_repository
from goodfence.layers import LayerSnapshot, transport_layer_key
from goodfence.model import Finding, LayerKey, LayerRule, _dedupe_findings
from goodfence.policy_diff import diff_policies, load_policy_from_tree, load_policy_from_worktree
from goodfence.policy_rename import collect_layer_rename_pairs
from goodfence.ratchet import NON_WAIVABLE_RULES, Waiver, apply_waivers_tracked
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_check_json


MIXED = "goodfence-policy-mixed"
INVALID = "goodfence-baseline-invalid"
TODAY = dt.date(2026, 12, 11)
PYTHON = LayerRule("boundary", ("python",), ("app/**",), (), ("secret",), (), True, "Keep the app portable.")
JSTS = LayerRule("boundary", ("jsts",), ("app/**",), ("private/**",), (), (), True, "Keep the app portable.")


def put(repo: Path, rel: str, text: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def configure(repo: Path, *rules: LayerRule, **kwargs) -> None:
    put(repo, CONFIG_REL, format_config(target="main", layer_rules=rules, **kwargs))


def seed(repo: Path, *rules: LayerRule, edges=None, keep_legacy: bool = True):
    snap = scan_repository(repo, config=GoodfenceConfig(layer_rules=rules))
    measured = snap.layers.edges if snap.layers is not None else frozenset()
    put(repo, BASELINE_REL, format_baseline_toml(
        detect_clones(snap.functions) if keep_legacy else [],
        cycle_summaries_to_dict(compute_all_cycles(snap.graphs)) if keep_legacy else {},
        snap.suppression_counts if keep_legacy else {},
        layer_edges=measured if edges is None else edges,
    ))
    return measured


def replace_edges(repo: Path, edges) -> None:
    legacy = (repo / BASELINE_REL).read_text().split("\n[[layer_edge]]", 1)[0].rstrip() + "\n"
    put(repo, BASELINE_REL, legacy + ("\n" + format_layer_edges(edges) if edges else ""))


def check(repo: Path, *, target="main", ci: bool = True, langs=None, as_of=TODAY):
    return policy.evaluate_policy_check(repo, langs, target_ref=target, ci_mode=ci, as_of=as_of)


def hard(outcome):
    assert outcome.fatal_error is None, outcome.fatal_error
    return [f for f in outcome.findings if f.severity == "HARD FAIL"]


def waiver(repo: Path, key: LayerKey, *, rule=FORBIDDEN, omit=(), **updates):
    fields = {
        "id": "W-edge", "rule": rule, "symbol": key.canonical_json(), "reason": "Temporary transition",
        "expires": TODAY.isoformat(),
    } | updates
    text = "schema = 1\n\n[[waiver]]\n"
    put(repo, WAIVERS_REL, text + "".join(f"{k} = {toml_str(v)}\n" for k, v in fields.items() if k not in omit))


@pytest.fixture
def layer_reads(monkeypatch):
    listings, reads, legacy_walks = [], [], []
    init, source, metadata = LayerSnapshot.__init__, LayerSnapshot.source_bytes, LayerSnapshot.read_bytes
    legacy_walk = policy.walk_tree_files

    def seen_init(self, repo, config, *, tree_oid=None):
        listings.append(tree_oid)
        init(self, repo, config, tree_oid=tree_oid)

    def seen_source(self, paths):
        for path, data in source(self, paths):
            reads.append((self.tree_oid, "source", path))
            yield path, data

    def seen_metadata(self, path):
        data = metadata(self, path)
        reads.append((self.tree_oid, "metadata", path))
        return data

    def seen_legacy_walk(repo, tree_oid, ext, **kwargs):
        legacy_walks.append(tree_oid)
        return legacy_walk(repo, tree_oid, ext, **kwargs)

    monkeypatch.setattr(LayerSnapshot, "__init__", seen_init)
    monkeypatch.setattr(LayerSnapshot, "source_bytes", seen_source)
    monkeypatch.setattr(LayerSnapshot, "read_bytes", seen_metadata)
    monkeypatch.setattr(policy, "walk_tree_files", seen_legacy_walk)
    return listings, reads, legacy_walks


def assert_prospective(repo, observed, expected_scans, *, target=None):
    listings, reads, _ = observed
    prospective = git_run(repo, "merge-tree", "--write-tree", "main", "HEAD").stdout.strip()
    expected = [prospective] * expected_scans + ([target] if target else [])
    assert listings == expected
    assert reads and {tree for tree, _, _ in reads} == set(expected)
    listings.clear()
    reads.clear()


def test_bootstrap_with_debt_requires_fresh_init_and_policy_only(tmp_path):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.py": "import secret\n"})
    git_run(repo, "checkout", "-b", "proposal")
    configure(repo, PYTHON)
    key, = seed(repo, PYTHON)
    git_commit_all(repo, "bootstrap exact layer debt")
    out = check(repo)
    assert not hard(out)
    assert out.notices[0].startswith("[BOOTSTRAP]")

    put(repo, "app/client.py", "import secret\nmarker = 1\n")
    git_commit_all(repo, "mixed first adoption")
    assert [f.rule for f in hard(check(repo))] == [MIXED]
    git_run(repo, "checkout", "HEAD^", "--", "app/client.py")
    replace_edges(repo, {replace(key, source="app/future.py")})
    git_commit_all(repo, "substitute a fabricated row")
    assert {f.rule for f in hard(check(repo))} == {STALE, FORBIDDEN}

    replace_edges(repo, {key})
    put(repo, WAIVERS_REL, 'schema=1\n[[waiver]]\nid="W-old"\nrule="goodfence-file-size"\nreason="test"\nexpires="2099-01-01"\n')
    put(
        repo, VARIANTS_REL,
        'schema=1\ndetector="goodfence/2"\n[[variant]]\ntokens=10\nmembers=["a","b"]\n'
        'reason="test"\nparity="a"\nsigned="owner"\n',
    )
    git_commit_all(repo, "bootstrap cannot preauthorize waivers or variants")
    assert {f.file for f in hard(check(repo)) if f.rule == "goodfence-bootstrap-inconsistent"} == {
        WAIVERS_REL, VARIANTS_REL,
    }


def test_adopt_unresolved_then_operand_change_and_stale_repair(tmp_path, layer_reads):
    repo = tmp_path / "repo"
    code = "import importlib\nimportlib.import_module(name)\n"
    git_init_and_commit(repo, {"app/client.py": code})
    configure(repo)
    seed(repo)
    git_commit_all(repo, "established feature-off policy")
    git_run(repo, "checkout", "-b", "adopt")
    configure(repo, PYTHON)
    original, = seed(repo, PYTHON)
    assert original.kind == "unresolved"
    assert original.target == compact_json(("py-load", compact_json(("importlib.import_module", '[["NAME","name"]]'))))
    layer_reads[0].clear()
    layer_reads[1].clear()
    git_commit_all(repo, "adopt unresolved loader")
    out = check(repo)
    assert not hard(out)
    assert any("policy-only loosening" in n and original.canonical_json() in n for n in out.notices)
    assert_prospective(repo, layer_reads, 1)

    replace_edges(repo, {original, replace(original, source="app/future.py")})
    git_commit_all(repo, "add debt without a witness")
    stale, = hard(check(repo))
    assert stale.rule == STALE and "future.py" in stale.symbol
    assert_prospective(repo, layer_reads, 1)

    git_run(repo, "checkout", "-b", "change-code", "HEAD^")
    git_run(repo, "branch", "-f", "main", "HEAD")
    put(repo, "app/client.py", code.replace("(name)", "(other)"))
    git_commit_all(repo, "change the computed loader")
    findings = hard(check(repo))
    assert {f.rule for f in findings} == {UNRESOLVED, STALE}
    assert next(f for f in findings if f.rule == UNRESOLVED).symbol != original.canonical_json()
    put(repo, "app/client.py", code.replace("(name)", '("secret")'))
    git_commit_all(repo, "resolve the old expression to a forbidden endpoint")
    assert {f.rule for f in hard(check(repo))} == {STALE, FORBIDDEN}
    put(repo, "app/client.py", code.replace("(name)", '("allowed")'))
    git_commit_all(repo, "resolve the loader to a permitted endpoint")
    stale, = hard(check(repo))
    assert (stale.rule, stale.symbol) == (STALE, original.canonical_json())
    assert "goodfence accept" in stale.detail
    replace_edges(repo, ())
    git_commit_all(repo, "retire the absent layer row")
    assert not hard(check(repo))
    assert layer_reads[2] == []


def test_repair_invalid_target_only_measures_proposed_policy(tmp_path, layer_reads):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.ts": 'import "../private/api";\n', "private/api.ts": "export const api = 1;\n",
                               "tsconfig.json": '{"compilerOptions": {}}\n'})
    configure(repo, JSTS)
    edge, = seed(repo, JSTS)
    waiver(repo, edge, symbol="*")
    git_commit_all(repo, "preseeded wildcard invalidates protected policy")
    git_run(repo, "checkout", "-b", "repair")
    (repo / WAIVERS_REL).unlink()
    git_commit_all(repo, "policy-only removal of invalid waiver")
    layer_reads[0].clear()
    layer_reads[1].clear()
    out = check(repo)
    assert not hard(out)
    assert out.notices == ["[OWNER REVIEW REQUIRED] policy-only repair of invalid target policy"]
    assert_prospective(repo, layer_reads, 1)
    put(repo, "app/client.ts", 'import "../private/api";\nconst x=0;\n')
    git_commit_all(repo, "combine repair with code")
    assert [f.rule for f in hard(check(repo))] == [INVALID]
    assert layer_reads[0] == []


@pytest.mark.parametrize("change", [
    {"from_globs": ("app/client.py",)},
    {"to_external": ("secret",), "waivable": True},
    {"except_from": ("app/internal/**",)},
    {"id": "new-boundary"},
    {"to_globs": ("src/secret.py/**",)},
    {"to_external": ("secret",), "to_globs": ()},
])
def test_mixed_loosenings_include_file_vs_descendants(tmp_path, change):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.py": "pass\n", "src/secret.py": "value = 1\n"})
    initial = replace(PYTHON, to_globs=("src/secret.py",), to_external=()) if "to_globs" in change else PYTHON
    configure(repo, initial)
    seed(repo, initial)
    git_commit_all(repo, "protected policy")
    git_run(repo, "checkout", "-b", "loosen")
    configure(repo, replace(initial, **change))
    put(repo, ".goodfence/notes.txt", "non-policy file\n")
    git_commit_all(repo, "combined policy and code")
    assert {f.rule for f in hard(check(repo))} == {MIXED}


@pytest.mark.parametrize(("updates", "tightens", "loosens"), [
    ({"from_globs": ("app/**", "future/**")}, True, False),
    ({"from_globs": ("other/**",)}, False, True),
    ({"to_globs": ("private/api.ts",)}, False, True),
    ({"to_globs": ("private/api.ts", "ignored.ts")}, True, True),
    ({"to_external": ("react",), "to_globs": ()}, False, True),
    ({"langs": ("jsts", "python")}, True, False),
    ({"except_from": ("app/private/**",)}, False, True),
    ({"except_from": ()}, True, False),
    ({"dev": False}, False, True),
    ({"reason": "Editorial change"}, False, False),
])
def test_rule_diff_directions(tmp_path, updates, tightens, loosens):
    rule = replace(JSTS, langs=("jsts", "rust"), except_from=("app/private/tools/**",)) if "dev" in updates else replace(
        JSTS, except_from=("app/private/tools/**",),
    )
    configure(tmp_path, rule)
    old = load_policy_from_worktree(tmp_path)
    configure(tmp_path, replace(rule, **updates))
    new = load_policy_from_worktree(tmp_path)
    assert not old.errors and not new.errors
    diff = diff_policies(old, new, changed_policy_files=(CONFIG_REL,))
    assert (bool(diff.tightened), bool(diff.loosened)) == (tightens, loosens), diff


def test_twelve_distinct_keys_and_equal_size_swap(tmp_path):
    repo = tmp_path / "repo"
    names = tuple(f"secret_{i}" for i in range(13))
    rule = replace(PYTHON, to_external=names)
    code = "import " + ", ".join(names[:12]) + "\n"
    git_init_and_commit(repo, {"app/client.py": code})
    configure(repo, rule)
    edges = seed(repo, rule)
    assert len(edges) == 12
    git_commit_all(repo, "protected twelve distinct permissions")
    git_run(repo, "checkout", "-b", "swap")
    put(repo, "app/client.py", code + f"import {names[0]}\n")
    git_commit_all(repo, "repeated statement is covered by the same key")
    assert not hard(check(repo))
    put(repo, "app/client.py", code.replace("secret_11", "secret_12"))
    git_commit_all(repo, "trade one endpoint for another")
    findings = {f.rule: f for f in hard(check(repo))}
    assert set(findings) == {STALE, FORBIDDEN}
    assert "secret_11" in findings[STALE].symbol and "secret_12" in findings[FORBIDDEN].symbol
    assert findings[STALE].line == next(
        i - 5 for i, line in enumerate((repo / BASELINE_REL).read_text().splitlines(), 1)
        if line == 'target = "secret_11"'
    )
    replace_edges(repo, {replace(k, target="secret_12") if k.target == "secret_11" else k for k in edges})
    git_commit_all(repo, "attempt to transfer the retired allowance")
    assert {f.rule for f in hard(check(repo))} == {MIXED}


def test_exact_waiver_expiry_unused_and_missing_coverage_exit(tmp_path, capsys):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.py": "import secret\n"})
    rule = replace(PYTHON, waivable=True)
    configure(repo, rule)
    edge, = seed(repo, rule, edges=())
    waiver(repo, edge)
    git_commit_all(repo, "protected exact waiver")
    out = check(repo, langs="py")
    assert not hard(out)
    assert len(out.waived_notes) == 1 and edge.canonical_json() in out.waived_notes[0]
    out = check(repo, as_of=TODAY + dt.timedelta(days=1))
    assert {f.rule for f in hard(out)} == {FORBIDDEN, "goodfence-waiver-expired"}
    rc, data = run_check_json(repo, "--ci", "--target", "main", "--langs", "rs", capsys=capsys)
    assert rc == 2 and "--langs" in str(data) and "python" in str(data)
    git_run(repo, "checkout", "-b", "unused")
    put(repo, "app/client.py", "pass\n")
    git_commit_all(repo, "permitted future waiver")
    assert [f.rule for f in check(repo).findings] == ["goodfence-waiver-unused"]


@pytest.mark.parametrize(
    "invalid", ["wildcard", "omitted", "six-fields", "bad-date", "unwaivable", "duplicate", "stale", "integrity"],
)
def test_invalid_layer_waivers_at_bundle_load_and_application(tmp_path, invalid):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.py": "import secret\n"})
    rule = replace(PYTHON, waivable=invalid != "unwaivable")
    configure(repo, rule)
    edge, = seed(repo, rule, edges=())
    git_commit_all(repo, "protected policy")
    git_run(repo, "checkout", "-b", "waiver")
    options = {
        "wildcard": {"symbol": "*"},
        "omitted": {"omit": ("symbol",)},
        "six-fields": {"symbol": compact_json((*edge.as_tuple(), "extra"))},
        "bad-date": {"expires": "20261211"},
        "stale": {"rule": STALE},
        "integrity": {"rule": INTEGRITY},
    }
    waiver(repo, edge, **options.get(invalid, {}))
    if invalid == "duplicate":
        replace_edges(repo, {edge})
    git_commit_all(repo, "invalid layer waiver")
    assert {f.rule for f in hard(check(repo))} == {INVALID}
    assert {STALE, INTEGRITY} <= NON_WAIVABLE_RULES
    f = Finding("HARD FAIL", FORBIDDEN, edge.source, 1, edge.canonical_json(), "absent", "present")
    raw = Waiver("wild", FORBIDDEN, "invalid wildcard", TODAY)
    assert apply_waivers_tracked([f], [raw], layer_rules=(rule,), as_of=TODAY) == ([f], [], set())
    exact = replace(raw, symbol=edge.canonical_json())
    assert apply_waivers_tracked([f], [exact], as_of=TODAY) == ([f], [], set())


@pytest.mark.parametrize("first_adoption", [False, True])
def test_exception_path_move_checks_both_endpoints_and_first_adoption(tmp_path, first_adoption):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.py": "x = 1\n", "app/internal/old.py": "y = 1\n"})
    rule = replace(PYTHON, except_from=("app/internal/**",))
    initial = () if first_adoption else (rule,)
    configure(repo, *initial)
    seed(repo, *initial)
    git_commit_all(repo, "protected policy")
    git_run(repo, "checkout", "-b", "exempt")
    configure(repo, rule)
    put(repo, "app/internal/old.py", "y = 2\n")
    git_commit_all(repo, "protected-only edit")
    out = check(repo)
    assert not hard(out)
    assert "[OWNER REVIEW REQUIRED] protected path changed: app/internal/old.py" in out.notices
    git_run(repo, "mv", "app/client.py", "app/internal/client.py")
    git_commit_all(repo, "relocate normal importer into exception")
    assert {f.file for f in hard(check(repo)) if f.rule == MIXED} == {"app/internal/client.py", "app/internal/old.py"}


def test_dual_policy_scans_only_prospective_tree_and_reuses_reason_only(tmp_path, layer_reads):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.ts": 'import "../private/api";\n', "private/api.ts": "export const api = 0;\n",
                               "tsconfig.json": '{"compilerOptions":{"baseUrl":"."}}\n'})
    narrow = replace(JSTS, from_globs=("app/client.ts",))
    configure(repo, narrow)
    seed(repo, narrow, edges=(), keep_legacy=False)
    git_commit_all(repo, "initial policies")
    layer_reads[0].clear()
    layer_reads[1].clear()
    git_run(repo, "checkout", "-b", "proposal")
    configure(repo, replace(narrow, reason="Edited reason"))
    put(repo, "app/client.ts", '\n\nimport "../private/api";\nimport "../private/api";\n')
    git_commit_all(repo, "same resolution under both policies")
    f, = hard(check(repo))
    assert (f.rule, f.file, f.line) == (FORBIDDEN, "app/client.ts", 3)
    assert_prospective(repo, layer_reads, 1)

    configure(repo, JSTS, generated_globs=[])
    put(repo, "app/added.ts", 'import "../private/api";\n')
    git_commit_all(repo, "wider rule and changed discovery")
    assert {f.file for f in hard(check(repo)) if f.rule == FORBIDDEN} == {"app/client.ts", "app/added.ts"}
    assert {kind for _, kind, _ in layer_reads[1]} == {"source", "metadata"}
    assert_prospective(repo, layer_reads, 2)
    assert layer_reads[2] == []

    for rule in (FORBIDDEN, UNRESOLVED):
        f = Finding("HARD FAIL", rule, "app/client.ts", 4, "edge", "resolved", "present", "first reason", anchor="edge")
        earlier = replace(f, line=3, detail="another reason")
        assert _dedupe_findings([f, earlier]) == [earlier]


def test_layer_input_integrity_is_enforced_under_protected_policy(tmp_path):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.py": "pass\n"})
    rule = replace(PYTHON, waivable=True)
    configure(repo, rule)
    seed(repo, rule)
    waiver(repo, LayerKey("boundary", "python", "app/client.py", "external", "secret"))
    git_commit_all(repo, "protected policy")
    git_run(repo, "checkout", "-b", "bad-input")
    configure(repo, replace(rule, from_globs=("**",)))
    put(repo, "app/client.py", "invalid (\n")
    git_commit_all(repo, "malformed guarded input")
    f, = hard(check(repo))
    assert (f.rule, f.file, f.actual) == (INTEGRITY, "app/client.py", "python-syntax")
    assert not any(f.rule == "goodfence-waiver-unused" for f in check(repo).findings)


def test_diverged_target_metadata_combines_with_proposed_source(tmp_path, layer_reads):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {
        "app/client.ts": "export const client = 0;\n", "private/api.ts": "export const api = 0;\n",
        "public/api.ts": "export const api = 1;\n",
        "tsconfig.json": '{"compilerOptions":{"paths":{"@api":["./public/api"]}}}\n',
    })
    configure(repo, JSTS)
    seed(repo, JSTS)
    git_commit_all(repo, "initial layer policy")
    git_run(repo, "checkout", "-b", "proposal")
    put(repo, "app/client.ts", '\nimport {api} from "@api";\nexport const client = api;\n')
    git_commit_all(repo, "use the alias under the original metadata")
    assert not hard(check(repo))
    git_run(repo, "checkout", "main")
    put(repo, "tsconfig.json", '{"compilerOptions":{"paths":{"@api":["./private/api"]}}}\n')
    git_commit_all(repo, "redirect alias before the proposal merges")
    git_run(repo, "checkout", "proposal")
    layer_reads[0].clear()
    layer_reads[1].clear()
    f, = hard(check(repo))
    assert (f.rule, f.file, f.line) == (FORBIDDEN, "app/client.ts", 2)
    assert {kind for _, kind, _ in layer_reads[1]} == {"source", "metadata"}
    assert_prospective(repo, layer_reads, 1)


def test_stale_location_uses_the_real_toml_row(tmp_path):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.py": "import secret\n"})
    configure(repo, PYTHON)
    seed(repo, PYTHON)
    baseline = (repo / BASELINE_REL).read_text()
    baseline = baseline.replace(
        '[[layer_edge]]', '# [[layer_edge]]\n[[ "\\u006cayer_edge" ]] # actual row',
    )
    baseline = baseline.replace('rule = "boundary"', 'rule = """boundary"""')
    put(repo, BASELINE_REL, baseline)
    git_commit_all(repo, "protect debt with an escaped TOML key")
    git_run(repo, "checkout", "-b", "fix")
    put(repo, "app/client.py", "pass\n")
    git_commit_all(repo, "remove the dependency but leave its row")
    stale, = hard(check(repo))
    assert stale.rule == STALE
    assert baseline.splitlines()[stale.line - 1].endswith("# actual row")


def js_client(relative: str, size: int = 300) -> str:
    filler = "".join(f"// keep a line {i} with stable bytes\n" for i in range(11))
    return f'import "{relative}";\n' + filler[:size - 1] + "\n"


@pytest.mark.parametrize("move", ["source", "target", "both"])
def test_durable_rekey_and_successor_preserve_legacy_cycle_rows(tmp_path, layer_reads, move):
    repo = tmp_path / "repo"
    old_source, old_target = "app/client.ts", "private/api.ts"
    new_source = "app/sub/client.ts" if move in {"source", "both"} else old_source
    new_target = "private/bpi.ts" if move in {"target", "both"} else old_target
    git_init_and_commit(repo, {
        old_source: js_client("../private/api"), old_target: "export const api = 1;\n",
        "legacy/__init__.py": "", "legacy/a.py": "from . import b\n",
        "legacy/b.py": "from . import a\n",
    })
    configure(repo, JSTS)
    old_key, = seed(repo, JSTS)
    assert old_key.target == old_target
    baseline = (repo / BASELINE_REL).read_text()
    assert '[cycles."python:legacy"]' in baseline and 'in_cycle = 2' in baseline
    target = git_commit_all(repo, "protect layer and legacy cycle debt")
    layer_reads[0].clear()
    layer_reads[1].clear()

    git_run(repo, "checkout", "-b", "rename")
    for old, new in ((old_source, new_source), (old_target, new_target), ("legacy", "legacy_moved")):
        if old != new:
            (repo / new).parent.mkdir(parents=True, exist_ok=True)
            git_run(repo, "mv", old, new)
    relative = ("../../" if old_source != new_source else "../") + new_target.removesuffix(".ts")
    put(repo, new_source, js_client(relative))
    staged, error = collect_layer_rename_pairs(repo, target, include_staged=True)
    assert error is None
    assert {p: staged.get(p, p) for p in (old_source, old_target)} == {
        old_source: new_source, old_target: new_target,
    }
    if move != "target":
        assert f"R091\t{old_source}\t{new_source}" in git_run(repo, "diff", "-M90%", "--name-status", target).stdout

    old_rows = git_commit_all(repo, "rename without persisting layer permission")
    new_key = replace(old_key, source=new_source, target=new_target)
    failures = {f.rule: f for f in hard(check(repo))}
    assert failures[STALE].symbol == old_key.canonical_json()
    assert new_key.canonical_json() in failures[STALE].detail
    assert failures[FORBIDDEN].symbol == new_key.canonical_json()
    assert_prospective(repo, layer_reads, 1, target=target)
    assert layer_reads[2] == []

    # The accept seam uses the shared rename helper, then intersects with live evidence.
    assert collect_layer_rename_pairs(repo, target, old_rows) == (staged, None)
    measured = scan_repository(repo, config=GoodfenceConfig(layer_rules=(JSTS,))).layers.edges
    persisted = {transport_layer_key(old_key, staged)} & measured
    assert persisted == {new_key}
    replace_edges(repo, persisted)
    git_commit_all(repo, "persist the equivalent layer key only")
    assert {f.rule for f in hard(check(repo))} == {"goodfence-cycle-new"}
    assert '[cycles."python:legacy"]' in (repo / BASELINE_REL).read_text()
    (repo / BASELINE_REL).write_bytes(policy.rekey_preview(repo, "main"))
    renamed = git_commit_all(repo, "persist the legacy cycle package spelling")
    layer_reads[0].clear()
    layer_reads[1].clear()
    assert not hard(check(repo))
    assert_prospective(repo, layer_reads, 1, target=target)
    assert layer_reads[2] == []
    assert '[cycles."python:legacy_moved"]' in (repo / BASELINE_REL).read_text()
    git_run(repo, "branch", "-f", "main", "HEAD")
    assert collect_layer_rename_pairs(repo, renamed, "main") == ({}, None)
    put(repo, new_source, "\n" + js_client(relative))
    git_commit_all(repo, "successor preserves exact layer identity")
    assert not hard(check(repo))


@pytest.mark.parametrize("case", ["copy", "ambiguous-add", "ambiguous-delete", "below-threshold", "different-target"])
def test_rename_negative_controls(tmp_path, case):
    repo = tmp_path / "repo"
    source, moved = "app/client.ts", "app/sub/client.ts"
    size = 245 if case == "below-threshold" else 300
    files = {source: js_client("../private/api", size), "private/api.ts": "export const api = 1;\n"}
    if case == "ambiguous-delete":
        files["app/alternate.ts"] = files[source]
    git_init_and_commit(repo, files)
    configure(repo, JSTS)
    seed(repo, JSTS, keep_legacy=False)
    target = git_commit_all(repo, "protect the old edge only")
    git_run(repo, "checkout", "-b", "rename")
    if case != "copy":
        (repo / source).unlink()
    if case == "ambiguous-delete":
        (repo / "app/alternate.ts").unlink()
    if case == "ambiguous-add":
        put(repo, "app/elsewhere/client.ts", js_client("../../private/api", size))
    if case == "different-target":
        put(repo, "private/bpi.ts", "export const different = 7;\n")
    operand = "../../private/bpi" if case == "different-target" else "../../private/api"
    put(repo, moved, js_client(operand, size))
    head = git_commit_all(repo, "try to transfer authorization")
    pair_map, error = collect_layer_rename_pairs(repo, target, head)
    raw = git_run(repo, "diff", "-M90%", "--name-status", target, head).stdout
    assert error is None
    if case == "different-target":
        assert pair_map == {source: moved}
    else:
        assert pair_map == {}
    if case.startswith("ambiguous"):
        assert "R091" in raw
    if case == "below-threshold":
        assert "R089" in git_run(repo, "diff", "-M", "--name-status", target, head).stdout
    findings = hard(check(repo))
    assert any(f.rule == FORBIDDEN and f.file == moved for f in findings)
    assert any(f.rule == STALE for f in findings) == (case != "copy")


def test_layer_rename_avoids_target_walk_with_no_legacy_permissions(tmp_path, layer_reads):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.ts": js_client("../private/api"), "private/api.ts": "export const api = 1;\n"})
    configure(repo, JSTS)
    old_key, = seed(repo, JSTS, keep_legacy=False)
    git_commit_all(repo, "layer-only protected policy")
    git_run(repo, "checkout", "-b", "rename")
    (repo / "app/sub").mkdir()
    git_run(repo, "mv", "app/client.ts", "app/sub/client.ts")
    put(repo, "app/sub/client.ts", js_client("../../private/api"))
    replace_edges(repo, {replace(old_key, source="app/sub/client.ts")})
    git_commit_all(repo, "durable move")
    layer_reads[0].clear()
    layer_reads[1].clear()
    assert not hard(check(repo))
    assert_prospective(repo, layer_reads, 1)
    assert layer_reads[2] == []


@pytest.mark.parametrize("rewrite", ["unchanged", "same", "shorter", "longer", "different-id"])
def test_waiver_rename_requires_explicit_same_identity(tmp_path, rewrite):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.ts": js_client("../private/api"), "private/api.ts": "export const api = 1;\n"})
    rule = replace(JSTS, waivable=True)
    configure(repo, rule)
    old_key, = seed(repo, rule, edges=(), keep_legacy=False)
    waiver(repo, old_key, expires="2026-12-20")
    git_commit_all(repo, "protect an exact waiver")
    git_run(repo, "checkout", "-b", "waiver-rename")
    (repo / "app/sub").mkdir()
    git_run(repo, "mv", old_key.source, "app/sub/client.ts")
    put(repo, "app/sub/client.ts", js_client("../../private/api"))
    new_key = replace(old_key, source="app/sub/client.ts")
    if rewrite != "unchanged":
        expiry = {"shorter": "2026-12-19", "longer": "2026-12-21"}.get(rewrite, "2026-12-20")
        waiver(repo, new_key, expires=expiry, id="W-other" if rewrite == "different-id" else "W-edge")
    git_commit_all(repo, "rename a waived importer")
    out = check(repo)
    if rewrite in {"same", "shorter"}:
        assert not hard(out)
        assert len(out.waived_notes) == (2 if rewrite == "shorter" else 1)
        assert all(new_key.canonical_json() in note for note in out.waived_notes)
    else:
        assert MIXED in {f.rule for f in hard(out)}
        if rewrite == "unchanged":
            f, = [f for f in hard(out) if f.rule == FORBIDDEN]
            assert f.symbol == new_key.canonical_json()


def test_collision_blocks_transport_across_baseline_and_waivers(tmp_path):
    configure(tmp_path, replace(PYTHON, waivable=True))
    a, b, c, d = (LayerKey("boundary", "python", f"app/{letter}.py", "external", "secret") for letter in "abcd")
    put(tmp_path, BASELINE_REL, format_baseline_toml([], {}, {}, layer_edges=(a, b)))
    waiver(tmp_path, c)
    bundle = load_policy_from_worktree(tmp_path)
    assert not bundle.errors
    actual, pairs = policy_rename.transport_layer_policy(bundle, {a.source: b.source, b.source: c.source})
    assert (actual, pairs) == (bundle, {})
    actual, pairs = policy_rename.transport_layer_policy(bundle, {a.source: d.source, b.source: c.source})
    assert pairs == {a: d} and actual.layer_edges == {b, d}
    assert actual.waivers_raw == bundle.waivers_raw


def test_worktree_recreated_old_path_and_incompatible_role_do_not_rename(tmp_path):
    repo = tmp_path / "repo"
    text = "x = 1\n"
    target = git_init_and_commit(repo, {"from.py": text, "source.py": "y = 2\n"})
    git_run(repo, "mv", "from.py", "renamed.py")
    git_run(repo, "mv", "source.py", "source.ts")
    put(repo, "from.py", text)
    assert collect_layer_rename_pairs(repo, target, include_staged=True) == ({}, None)
    (repo / "from.py").unlink()
    assert collect_layer_rename_pairs(repo, target, include_staged=True) == ({"from.py": "renamed.py"}, None)


@pytest.mark.parametrize("ci", [False, True])
def test_jsts_resolution_uncertainty_through_check(tmp_path, ci):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/entry.ts": ""})
    external = replace(JSTS, id="external", to_globs=(), to_external=("events", "react"))
    paths = replace(JSTS, to_globs=("private/**", "packages/core/**"))
    configure(repo, paths, external, mode="team")
    seed(repo, paths, external)
    git_commit_all(repo, "protect the boundaries")
    git_run(repo, "checkout", "-b", "deps")
    put(repo, "package.json", '{"workspaces":["packages/{core,utils}"]}')
    put(repo, "packages/core/package.json", '{"name":"@acme/core","main":"index.js"}')
    put(repo, "packages/core/index.js", "")
    put(repo, "packages/utils/package.json", '{"name":"@acme/utils","main":"dist/index.js","types":"src/index.ts"}')
    put(repo, "packages/utils/src/index.ts", "")
    put(repo, "private/session.v2.ts", "")
    put(repo, "app/entry.ts", 'import "../private/session.v2";\nimport "@acme/core";\nimport "@acme/utils";\n'
                             'interface Loader { require(id: string): unknown }\n'
                             'class X extends require("events") {}\n')
    put(repo, "app/mapped/tsconfig.json", '{"compilerOptions":{"paths":{"*":["types/*"]}}}')
    put(repo, "app/mapped/index.ts", 'import "react";\n')
    git_commit_all(repo, "add imports and resolver metadata")

    def measured():
        return {(f.file, f.line, f.rule, json.loads(f.symbol)[0]) for f in hard(check(repo, ci=ci))}

    assert measured() == {
        ("app/entry.ts", 1, FORBIDDEN, "boundary"), ("app/entry.ts", 2, FORBIDDEN, "boundary"),
        ("app/entry.ts", 3, UNRESOLVED, "boundary"), ("app/entry.ts", 5, FORBIDDEN, "external"),
        ("app/mapped/index.ts", 1, UNRESOLVED, "boundary"), ("app/mapped/index.ts", 1, UNRESOLVED, "external"),
    }
    put(repo, "package.json", '{"workspaces":["packages/@(core|utils)"]}')
    (repo / "app/mapped/tsconfig.json").unlink()
    git_commit_all(repo, "use unsupported workspace syntax and remove the paths mapping")
    assert measured() == {
        ("app/entry.ts", 1, FORBIDDEN, "boundary"),
        ("app/entry.ts", 2, UNRESOLVED, "boundary"), ("app/entry.ts", 2, UNRESOLVED, "external"),
        ("app/entry.ts", 3, UNRESOLVED, "boundary"), ("app/entry.ts", 3, UNRESOLVED, "external"),
        ("app/entry.ts", 5, UNRESOLVED, "boundary"), ("app/entry.ts", 5, UNRESOLVED, "external"),
        ("app/mapped/index.ts", 1, UNRESOLVED, "boundary"), ("app/mapped/index.ts", 1, UNRESOLVED, "external"),
    }
    put(repo, "package.json", '{"workspaces":["packages/*"]}')
    git_commit_all(repo, "restore known ownership without the paths mapping")
    assert ("app/mapped/index.ts", 1, FORBIDDEN, "external") in measured()


@pytest.mark.parametrize("ci", [False, True])
def test_python_loader_sites_through_check(tmp_path, ci):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/__init__.py": "", "app/local.py": ""})
    external = replace(PYTHON, to_external=("fastapi",))
    paths = replace(PYTHON, id="paths", to_external=(), to_globs=("private/**",))
    configure(repo, external, paths, mode="team")
    seed(repo, external, paths)
    git_commit_all(repo, "protect the boundaries")
    git_run(repo, "checkout", "-b", "deps")
    put(repo, "app/main.py", '''import importlib.util
importlib.import_module(".routing", package="fastapi")
importlib.import_module(".local", package="app")
f = lambda module=importlib.import_module("fastapi"): module
def f(arg: importlib.import_module("fastapi")):
    return (importlib.import_module)(
        arg,
    )
''')
    git_commit_all(repo, "add recognized and computed loaders")
    findings = hard(check(repo, ci=ci))
    assert {(f.rule, f.line, json.loads(f.symbol)[0]) for f in findings} == {
        (FORBIDDEN, 2, "boundary"), (UNRESOLVED, 6, "boundary"), (UNRESOLVED, 6, "paths"),
    }
    forbidden = next(f for f in findings if f.rule == FORBIDDEN)
    assert forbidden.symbol == LayerKey("boundary", "python", "app/main.py", "external", "fastapi").canonical_json()


@pytest.mark.parametrize("ci", [False, True])
def test_rust_manifest_and_include_through_check(tmp_path, ci, capsys):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {
        "core/Cargo.toml": '[project]\nname="consumer"\n',
        "core/src/lib.rs": "pub enum E { Variant }\nuse E::Variant;\n",
        "private/Cargo.toml": '[package]\nname="private"\n',
        "private/src/lib.rs": "",
    })
    paths = LayerRule("paths", ("rust",), ("core/**",), ("private/**",), (), (), False, "Keep core independent.")
    external = replace(paths, id="external", to_globs=(), to_external=("wgpu", "dev_dep"))
    configure(repo, paths, external, mode="team")
    assert not seed(repo, paths, external)
    git_commit_all(repo, "protect the boundaries")
    git_run(repo, "checkout", "-b", "deps")
    put(repo, "core/Cargo.toml", '''[project]
name = "consumer"
[dependencies]
wgpu = {path = "../../outside-wgpu"}
[target.'cfg(unix)'.build_dependencies]
private = {path = "../private"}
[target.'cfg(unix)'.dev_dependencies]
dev_dep = "1"
''')
    put(repo, "core/src/lib.rs", 'pub enum E { Variant }\nuse E::Variant;\n::std::include!("../../private/src/lib.rs");\n')
    git_commit_all(repo, "add manifest dependencies and a physical inclusion")
    assert {(f.rule, f.file, f.line, json.loads(f.symbol)[0]) for f in hard(check(repo, ci=ci))} == {
        (UNRESOLVED, "core/Cargo.toml", 4, "paths"), (UNRESOLVED, "core/Cargo.toml", 4, "external"),
        (FORBIDDEN, "core/Cargo.toml", 6, "paths"), (FORBIDDEN, "core/src/lib.rs", 3, "paths"),
    }
    put(repo, "core/Cargo.toml", '[package]\nname="consumer"\nbuild=123\n')
    git_commit_all(repo, "replace Cargo input with an invalid build value")
    args = ("--ci", "--target", "main") if ci else ()
    rc, result = run_check_json(repo, *args, capsys=capsys)
    assert rc == 1
    assert {f["rule"] for f in result["findings"]} == {INTEGRITY}
    assert {f["actual"] for f in result["findings"]} == {"cargo-target"}


@pytest.mark.parametrize("ci", [False, True])
def test_rust_manifest_exclusion_fails_selector_validation(tmp_path, ci, capsys):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"core/Cargo.toml": '[package]\nname="consumer"', "core/src/lib.rs": ""})
    boundary = LayerRule("rust-guard", ("rust",), ("core/**",), (), ("wgpu",), (), False, "Keep core portable.")
    configure(repo, boundary)
    seed(repo, boundary)
    git_commit_all(repo, "protect the boundary")
    git_run(repo, "checkout", "-b", "excluded")
    configure(repo, replace(boundary, except_from=("core/Cargo.toml",)))
    git_commit_all(repo, "exclude the required Cargo importer")
    args = ("--ci", "--target", "main") if ci else ()
    rc, result = run_check_json(repo, *args, capsys=capsys)
    assert rc == 2
    assert "cargo-selector-granularity" in str(result)
    assert "rust-guard" in str(result) and "core/Cargo.toml" in str(result)


def test_tree_policy_keeps_layer_edges_when_another_policy_file_has_an_error(tmp_path):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"app/client.py": "import secret"})
    configure(repo, PYTHON)
    edges = seed(repo, PYTHON)
    good = git_commit_all(repo, "protect the existing edge")
    clean, err = load_policy_from_tree(repo, good)
    assert err is None and clean is not None and not clean.errors
    assert clean.layer_edges == edges and len(edges) == 1

    (repo / WAIVERS_REL).symlink_to("config.toml")
    bad = git_commit_all(repo, "add an invalid waiver file mode")
    invalid, err = load_policy_from_tree(repo, bad)
    assert err is None and invalid is not None
    assert len(invalid.errors) == 1 and invalid.errors[0].file == WAIVERS_REL
    assert invalid.layer_edges == edges


@pytest.mark.parametrize("ambiguity", ["none", "between-pairs", "unpaired-addition"])
def test_rename_batches_clear_only_unambiguous_pairs(tmp_path, monkeypatch, ambiguity):
    repo = tmp_path / "repo"
    count = 64
    files = {f"app/f{i}.py": f"var_{i} = {i}\n" for i in range(count)}
    if ambiguity == "between-pairs":
        files["app/f1.py"] = files["app/f0.py"]
    target = git_init_and_commit(repo, files)
    (repo / "app/sub").mkdir()
    expected = {source: source.replace("app/", "app/sub/") for source in files}
    for source, dest in expected.items():
        (repo / source).rename(repo / dest)
    if ambiguity == "unpaired-addition":
        put(repo, "app/sub/extra.py", files["app/f0.py"])
    head = git_commit_all(repo, "move the files")
    git_calls = []
    run_git_bytes = policy_rename.run_git_bytes

    def counted(repo, args, **kwargs):
        git_calls.append(args)
        return run_git_bytes(repo, args, **kwargs)

    monkeypatch.setattr(policy_rename, "run_git_bytes", counted)
    if ambiguity != "none":
        del expected["app/f0.py"]
    if ambiguity == "between-pairs":
        del expected["app/f1.py"]
    assert collect_layer_rename_pairs(repo, target, head) == (expected, None)
    if ambiguity == "none":
        assert len(git_calls) <= 4 + 2 * (count - 1).bit_length()
