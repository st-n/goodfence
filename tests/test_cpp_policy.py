"""C++ policy authority, exact permissions and transport across Git snapshots."""
from collections import Counter
from dataclasses import replace
from datetime import date
import json
from types import SimpleNamespace

import pytest

from goodfence import cli, impact, policy
from goodfence.baseline import BASELINE_REL, format_baseline_toml, parse_baseline_toml
from goodfence.config import CONFIG_REL, CPP_LAYER_ONLY, CppLayerConfig, format_config, parse_config
from goodfence.langs.registry import scan_files
from goodfence.layer_config import (
    LAYER_RULE_FORBIDDEN as FORBIDDEN, LAYER_RULE_INTEGRITY as INTEGRITY, LAYER_RULE_STALE as STALE,
    LAYER_RULE_UNRESOLVED as UNRESOLVED, parse_layer_waivers,
)
from goodfence.layers import evaluate_layers, transport_layer_key
from goodfence.model import Finding, LayerKey, LayerRule
from goodfence.policy_diff import (
    _build_policy_bundle, _diff_layer_rules, diff_policies, load_policy_from_tree,
    load_policy_from_worktree, policy_scan_matches,
)
from goodfence.policy_rename import collect_layer_rename_pairs, transport_layer_policy
from tests._kit import git_commit_all, git_init_and_commit, git_run

TODAY = date(2026, 12, 11)
MIXED = "goodfence-policy-mixed"
INVALID = "goodfence-baseline-invalid"
SRC = "app/view.cpp"
RULE = LayerRule("ui", ("cpp",), ("app/**",), ("store/**",), (), (), True, "One way.", True)
EXT = replace(RULE, to_globs=(), to_external=("sdk/**",))
CPP = CppLayerConfig((".",))
PATH = LayerKey("ui", "cpp", SRC, "path", "store/db.h")
EXTERNAL = replace(PATH, kind="external", target="sdk/a.h")
UNKNOWN = replace(PATH, kind="unresolved", target='["cpp-include","MACRO"]')


def config(cpp=CPP, rule=RULE, **kwargs):
    return format_config(target="main", mode="team", layer_rules=(rule,) if rule else (), cpp=cpp, **kwargs)


def bundle(cpp=CPP, rule=RULE, edges=()):
    result = _build_policy_bundle({CONFIG_REL: config(cpp, rule),
                                   BASELINE_REL: format_baseline_toml([], {}, {}, layer_edges=edges)})
    assert not result.errors
    return result


@pytest.mark.parametrize("root", [
    "/tmp", "C:temp", "x//a", "a/", "", "x/.", "./x", "x/../y", "x\\y", "x[0]", "a*", "b?",
    ".git", "x/.git", ".goodfence", "a/.goodfence/y", " inc", "a/ b", "x /a", "a\tb", "a\u200bb", "é" * 513,
])
def test_bad_root(root):
    assert parse_config(config(CppLayerConfig((root,))))[0] is None


@pytest.mark.parametrize("item", [
    "a/*", "b/**/c", "a?", "**", ".", "..", "a/.", "a/../b", "a//b", "x/y/", "©", "a b", "/h", "a:b",
])
def test_bad_header(item):
    assert parse_config(config(CppLayerConfig((), (item,))))[0] is None
    assert parse_config(config(CPP, replace(EXT, to_external=(item,))))[0] is None


@pytest.mark.parametrize("left,right", [
    ("a/**", "a/b.h"), ("a/**", "a/b/**"), ("a.h", "a.h"), ("a/b/c.h", "a/**"), ("a/**", "a/**"),
])
def test_intersections(left, right):
    assert "overlapping" in parse_config(config(CppLayerConfig((), (left,), (right,))))[1]


@pytest.mark.parametrize("field", [
    "external_modules=[]", "embed_roots=[]", "extra_sources=[]", "[layers.cpp.modules]",
    "[[layers.cpp.search]]", "include_dirs=[]",
])
def test_deferred_fields(field):
    text = config().replace("[[layers.forbid]]", field + "\n[[layers.forbid]]")
    assert "unknown field" in parse_config(text)[1]


@pytest.mark.parametrize("text", [
    config(None), config(CPP, None), config(languages=("python",)), config(CppLayerConfig(("a", "a"))),
    config(CppLayerConfig((), ("a", "a"))), config(CppLayerConfig((), (), ("b", "b"))),
    config(CPP, replace(EXT, langs=("cpp", "python"))), config(CPP, replace(RULE, langs=("c",))),
    config().replace("include_roots", "no_roots"), config().replace('include_roots = ["."]', "include_roots=1"),
])
def test_required_table_and_canonical_rules(text):
    assert parse_config(text)[0] is None


def test_round_trip_aliases_and_proper_descendants():
    ownership = CppLayerConfig(("z", ".", "a"), ("a", "c++/b.h"), ("a/**", "openssl/**"))
    text = config(ownership, EXT, languages=("c", "c++"))
    parsed, err = parse_config(text)
    assert not err and parsed.cpp == ownership
    assert config(parsed.cpp, parsed.layer_rules[0], languages=parsed.languages) == text


@pytest.mark.parametrize("left,right,expected", [
    (("a.h",), ("a.h", "b.h"), "tight"), (("sdk/x",), ("sdk/**",), "tight"),
    (("sdk/**",), ("sdk/x",), "loose"), (("sdk/**",), ("sdk/sub/**",), "loose"),
    (("sdk/**",), ("sdk/**", "sdk/a"), "same"), (("sdk/**",), ("sdk",), "loose"),
    (("sdk/**",), ("third/**",), "loose"),
])
def test_rule_only_diff(left, right, expected):
    loose, tight = [], []
    _diff_layer_rules(*(SimpleNamespace(layer_rules=[replace(EXT, to_external=v)]) for v in (left, right)),
                      loose, tight)
    assert ("loose" if loose else "tight" if tight else "same") == expected


@pytest.mark.parametrize("before,after", [
    (bundle(None, None), bundle()), (bundle(), bundle(None, None)),
    (bundle(), bundle(CppLayerConfig(()))),
    (bundle(CppLayerConfig(("inc", "."))), bundle(CppLayerConfig((".", "inc")))),
    (bundle(), bundle(CppLayerConfig((".",), ("x",)))),
    (bundle(), bundle(CppLayerConfig((".",), (), ("sdk/**",)))),
])
def test_ownership_changes(before, after):
    assert not policy_scan_matches(before.config, after.config, None)
    reasons = diff_policies(before, after).loosened
    assert sum("layers.cpp" in r for r in reasons) == 1


def test_set_reordering_and_comments_are_neutral():
    before = bundle(CppLayerConfig(("z", "a"), ("a", "b"), ("c", "d")))
    text = before.config_text.replace('"a", "b"', '"b","a"').replace('"c", "d"', '"d","c"') + "\n# hello"
    after = _build_policy_bundle({CONFIG_REL: text, BASELINE_REL: before.baseline_text})
    assert before.config == after.config
    assert policy_scan_matches(before.config, after.config, None)
    assert not diff_policies(before, after).loosened


def waiver(edge=EXTERNAL, **changes):
    return dict(id="w", rule=FORBIDDEN, symbol=edge.canonical_json(), reason="Legacy", expires=TODAY.isoformat()) | changes


@pytest.mark.parametrize("edge,rule", [(EXTERNAL, EXT), (PATH, RULE), (UNKNOWN, RULE)])
def test_debt_round_trip(edge, rule):
    b = bundle(rule=rule, edges=[edge])
    assert b.layer_edges == {edge}
    assert json.loads(edge.canonical_json()) == list(edge.as_tuple())


@pytest.mark.parametrize("edge", [
    replace(EXTERNAL, target="sdk/**"), replace(EXTERNAL, target="../x"), replace(EXTERNAL, target="a//x"),
    replace(UNKNOWN, target='["cpp-include", "X"]'), replace(UNKNOWN, target='["cpp-include",""]'),
    replace(UNKNOWN, target='["cpp-unknown","A"]'), replace(PATH, target="../x.h"),
])
def test_noncanonical_debt(edge):
    assert parse_baseline_toml(format_baseline_toml([], {}, {}, layer_edges=[edge]))[2]


@pytest.mark.parametrize("changes", [
    {"rule": INTEGRITY}, {"rule": STALE}, {"rule": UNRESOLVED}, {"id": ""}, {"symbol": "*"},
    {"symbol": replace(EXTERNAL, target="sdk/**").canonical_json()}, {"expires": "2026-02-30"},
    {"expires": "20261210"}, {"reason": "  "}, {"extra": "x"},
])
def test_rejected_waiver(changes):
    coverage, errors = parse_layer_waivers([EXT], frozenset(), [waiver(**changes)])
    assert not coverage and errors


@pytest.mark.parametrize("case", ["baseline", "other-waiver", "rule"])
def test_no_duplicate_or_nonwaivable_coverage(case):
    rules = [replace(EXT, waivable=case != "rule")]
    edges = frozenset([EXTERNAL] if case == "baseline" else [])
    rows = [waiver()] + ([waiver(id="w2")] if case == "other-waiver" else [])
    assert parse_layer_waivers(rules, edges, rows)[1]


@pytest.mark.parametrize("text,debt,waivers,want", [
    ("#include <sdk/a.h>", [EXTERNAL], [], []),
    ("#include <sdk/a.h>", [], [waiver()], []),
    ("#include <sdk/b.h>", [EXTERNAL], [], [FORBIDDEN, STALE]),
    ("#include <sdk/a.h>", [], [waiver(expires="2026-12-10")], [FORBIDDEN, "goodfence-waiver-expired"]),
    ("", [], [waiver()], ["goodfence-waiver-unused"]),
    ("", [EXTERNAL], [], [STALE]),
    ("#include MACRO", [UNKNOWN], [], []),
    ("#include OTHER", [UNKNOWN], [], [STALE, UNRESOLVED]),
    ("#include <", [EXTERNAL], [], [INTEGRITY]),
])
def test_evaluation(text, debt, waivers, want):
    layers = scan_files({SRC: text}, config=bundle(rule=EXT).config).layers
    got = evaluate_layers(layers, frozenset(debt), waivers=waivers, as_of=TODAY.isoformat())
    assert sorted(x.rule for x in got) == sorted(want)


def check(repo, ci=True, langs=None):
    return policy.evaluate_policy_check(repo, langs, target_ref="main", ci_mode=ci, as_of=TODAY)


@pytest.fixture
def repo(tmp_path):
    return tmp_path / "checkout"


def init(repo, text=config(), files=None):
    git_init_and_commit(repo, {CONFIG_REL: text, SRC: "", "store/db.h": "", "inc/unused": "",
                               "CMakeLists.txt": "project(x)"} | (files or {}))
    assert cli.cmd_init(repo, None) == 0
    target = git_commit_all(repo, "Initialize debt")
    git_run(repo, "checkout", "-b", "change")
    return target


@pytest.mark.parametrize("ci", [False, True])
@pytest.mark.parametrize("bad,cause", [
    (config().encode() + b"#\xff", "invalid-utf8"),
    (config().replace('["."]', '[".."]').encode(), "invalid-config"),
    (config().encode() + b"\nbad = ", "invalid-config"),
])
def test_public_invalid_stops_before_measurement(repo, monkeypatch, ci, bad, cause):
    init(repo)
    (repo / CONFIG_REL).write_bytes(bad)
    git_commit_all(repo, "Broken policy")
    monkeypatch.setattr(policy, "_scan_for_policy", lambda *a, **kw: pytest.fail("placeholder scan"))
    outcome = check(repo, ci)
    assert {f.rule for f in outcome.findings} >= {INTEGRITY, INVALID}
    failure, = (f for f in outcome.findings if f.rule == INTEGRITY)
    assert json.loads(failure.symbol) == ["", "cpp", CONFIG_REL, cause]


def test_case_a_aggregates_proposed_errors_directly(repo):
    target = init(repo)
    (repo / CONFIG_REL).write_text(config(CppLayerConfig(("inc",))))
    (repo / SRC).write_text("int x;")
    head = git_commit_all(repo, "Mix ownership and code")
    old, _ = load_policy_from_tree(repo, target)
    new, _ = load_policy_from_tree(repo, head)
    error = Finding("HARD FAIL", INVALID, BASELINE_REL, 1, "extra", "valid", "bad")
    out = policy._evaluate_against_target(repo=repo, cli_langs=None, target_commit=target, tree_P=head,
                                          pT=old, pP=replace(new, errors=(error,)), today=TODAY,
                                          apply_rename_map=True)
    assert out.findings.count(error) == 1
    assert {f.rule for f in out.findings} == {INVALID, MIXED}


@pytest.mark.parametrize("ci", [False, True])
@pytest.mark.parametrize("code", [False, True])
def test_ownership_authority(repo, ci, code):
    init(repo)
    (repo / CONFIG_REL).write_text(config(CppLayerConfig(("inc", "."))))
    if code:
        (repo / SRC).write_text("int x;")
    git_commit_all(repo, "Change search roots")
    out = check(repo, ci)
    assert not out.fatal_error
    assert {f.rule for f in out.findings} == ({MIXED} if code else set())
    assert any("OWNER REVIEW REQUIRED" in n and "layers.cpp" in n for n in out.notices) != code


@pytest.mark.parametrize("code", [False, True])
def test_bootstrap_without_initial_debt(repo, code):
    git_init_and_commit(repo, {SRC: ""})
    git_run(repo, "checkout", "-b", "adopt")
    (repo / ".goodfence").mkdir()
    (repo / CONFIG_REL).write_text(config())
    if code:
        (repo / SRC).write_text("int a;")
    assert cli.cmd_init(repo, None) == 0
    git_commit_all(repo, "First activation")
    out = check(repo)
    assert {f.rule for f in out.findings} == ({MIXED} if code else set())
    assert bool(out.notices) != code


@pytest.mark.parametrize("rename", ["from", "to", "none"])
def test_protected_endpoints(repo, rename):
    init(repo, config(protected_globs=("CMakeLists.txt",)))
    if rename == "from":
        git_run(repo, "mv", "CMakeLists.txt", "other")
    elif rename == "to":
        git_run(repo, "mv", "-f", "inc/unused", "CMakeLists.txt")
    else:
        (repo / "CMakeLists.txt").write_text("project(y)")
    git_commit_all(repo, "Build input")
    out = check(repo)
    assert any("protected path changed" in n for n in out.notices) == (rename == "none")
    assert {f.file for f in out.findings if f.rule == MIXED} == (set() if rename == "none" else {"CMakeLists.txt"})


def test_proposed_exception_is_protected(repo):
    init(repo)
    (repo / CONFIG_REL).write_text(config(rule=replace(RULE, except_from=(SRC,))))
    (repo / SRC).write_text("int x;")
    (repo / "other").write_text("other")
    git_commit_all(repo, "Exempt importer and change code")
    assert {f.file for f in check(repo).findings if f.rule == MIXED} == {SRC, CONFIG_REL}


def test_prospective_generated_bridge(repo):
    init(repo)
    (repo / SRC).write_text('#include "shim.pb.h"')
    git_commit_all(repo, "Reference generated header")
    git_run(repo, "checkout", "main")
    (repo / "app/shim.pb.h").write_text('\n#include <store/db.h>\n')
    git_commit_all(repo, "Independent generated header on target")
    git_run(repo, "checkout", "change")
    result = check(repo)
    failure, = result.findings
    assert (failure.rule, failure.line, failure.symbol) == (
        FORBIDDEN, 2, replace(PATH, source="app/shim.pb.h").canonical_json())


def test_unchanged_shim_is_its_own_importer(repo):
    init(repo, files={"app/shim.pb.h": "#include <store/db.h>"})
    (repo / SRC).write_text('#include "shim.pb.h"')
    git_commit_all(repo, "Use existing shim")
    out = check(repo)
    assert not out.findings and not out.fatal_error
    assert load_policy_from_worktree(repo).layer_edges == {replace(PATH, source="app/shim.pb.h")}


def test_check_shadow_and_lang_coverage(repo):
    init(repo, files={SRC: "#include <vector>", "other/vector": ""})
    out = check(repo)
    assert not out.findings and "cpp-std-shadow" in out.notices[0]
    assert "omits required" in check(repo, langs="python").fatal_error


def test_invalid_never_authorizes_write(repo, capsys):
    init(repo, files={SRC: "#include <store/db.h>"})
    before = (repo / BASELINE_REL).read_bytes()
    (repo / SRC).write_bytes(b"\0")
    capsys.readouterr()
    assert cli.cmd_report(repo, None, layer_baseline=True) != 0
    assert "[[layer_edge]]" not in capsys.readouterr().out
    assert cli.cmd_accept(repo, None, target_ref="main") != 0
    assert (repo / BASELINE_REL).read_bytes() == before


@pytest.mark.parametrize("edge,rule", [(PATH, RULE), (EXTERNAL, EXT), (UNKNOWN, RULE)])
def test_transport_exact_endpoints_only(edge, rule):
    pairs = {SRC: "app/renamed.cpp", edge.target: "other", ".": "root", "sdk/**": "new/**"}
    expected = replace(edge, source=pairs[SRC], target="other" if edge == PATH else edge.target)
    assert transport_layer_key(edge, pairs) == expected
    before = bundle(rule=rule, edges=[edge])
    after, mapping = transport_layer_policy(before, pairs)
    assert after.config == before.config and after.layer_edges == {expected}
    assert mapping == {edge: expected}


@pytest.mark.parametrize("dest,allowed", [
    ("app/next.cpp", True), ("app/next.ixx", False), ("app/next.CPP", True),
    ("app/next.py", False), ("app/sub/test.cpp", True),
])
def test_git_role_compatibility(repo, dest, allowed):
    base = git_init_and_commit(repo, {SRC: "#include HEADER\n"})
    (repo / dest).parent.mkdir(exist_ok=True)
    git_run(repo, "mv", SRC, dest)
    head = git_commit_all(repo, "Relocate")
    assert collect_layer_rename_pairs(repo, base, head) == ({SRC: dest} if allowed else {}, None)


def test_transport_collision():
    dest = replace(PATH, source="another.cpp")
    old = bundle(edges=[PATH, dest])
    assert transport_layer_policy(old, {SRC: dest.source}) == (old, {})


@pytest.mark.parametrize("suffix", sorted(CPP_LAYER_ONLY))
def test_attribution(suffix):
    assert impact.attribute([(UNRESOLVED, "new" + suffix.upper(), "HARD FAIL")]) == (UNRESOLVED, "cpp")


@pytest.mark.parametrize("edge,field", [(PATH, "forbidden_rows"), (UNKNOWN, "unresolved_rows")])
@pytest.mark.parametrize("changed", [False, True])
def test_impact_requires_same_ownership(edge, field, changed):
    old = bundle(edges=[edge])
    current = bundle(CppLayerConfig(()) if changed else CPP)
    measured = Counter()
    impact._compare(old, current, TODAY, measured)
    assert measured[field] == int(not changed)


@pytest.mark.parametrize("ci", [True, False])
def test_protected_cpp_authority_even_if_proposed_bytes_are_unidentifiable(repo, ci):
    init(repo)
    (repo / CONFIG_REL).write_bytes(b"\xff")
    git_commit_all(repo, "Break encoding")
    outcome = check(repo, ci)
    assert {(f.rule, f.file) for f in outcome.findings} == {(INVALID, CONFIG_REL), (INTEGRITY, CONFIG_REL)}
    assert next(f for f in outcome.findings if f.rule == INTEGRITY).actual == "invalid-utf8"


def test_invalid_inline_cpp_table_still_identifiable():
    bad = _build_policy_bundle({CONFIG_REL: "layers = {cpp = {include_roots = 1}}"})
    assert {f.rule for f in bad.errors} == {INVALID, INTEGRITY}
