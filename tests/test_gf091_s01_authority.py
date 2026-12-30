"""C++ ownership, scan reuse, and policy authority on prospective Git trees."""

from dataclasses import replace
from datetime import date
import json
import os

import pytest

from goodfence import cli, policy
from goodfence.baseline import BASELINE_REL, WAIVERS_REL, format_baseline_toml
from goodfence.config import CONFIG_REL, format_config, toml_str
from goodfence.config_values import CppLayerConfig, CppSearch
from goodfence.layer_config import LAYER_RULE_FORBIDDEN as FORBIDDEN
from goodfence.model import LayerKey, LayerRule
from goodfence.policy_diff import (
    _build_policy_bundle, diff_policies, load_policy_from_worktree, policy_scan_matches,
)
from goodfence.policy_paths import POLICY_FILE_SET, check_tree_policy_aliases, check_worktree_policy_aliases
from goodfence.policy_pins import verify_local_policy_pin, write_local_policy_pin
from goodfence.policy_rename import transport_layer_policy
from tests._kit import git_commit_all, git_init_and_commit, git_run

MIXED = "goodfence-policy-mixed"
SRC = "src/app.cpp"
RULE = LayerRule("boundary", ("cpp",), ("src/**",), ("secret/**",), (), (), True, "Separate.", True)
EXTRA = replace(RULE, id="second", to_globs=("other/**",))
PROFILE = CppSearch("desktop", (SRC, "src/shared.cpp"), ("z", "a"), ("q1", "q2"), ("s1", "s2"), "z")
CPP = CppLayerConfig(("z", "a"), search=(PROFILE,))


def config(cpp=CPP, rules=(RULE,), **fields):
    return format_config(mode="team", target="main", languages=("cpp",), cpp=cpp, layer_rules=rules, **fields)


def bundle(cpp=CPP, rules=(RULE,), **fields):
    value = _build_policy_bundle({CONFIG_REL: config(cpp, rules, **fields)})
    assert not value.errors
    return value


def changed_profile(**changes):
    return replace(CPP, search=(replace(PROFILE, **changes),))


def assert_ownership_change(old, new):
    for left, right in ((old, new), (new, old)):
        assert not policy_scan_matches(left.config, right.config, None)
        assert not policy_scan_matches(left.config, right.config, "cpp")
        diff = diff_policies(left, right)
        assert sum("layers.cpp" in reason for reason in diff.loosened) == 1


def test_root_permutation_is_authority_sensitive():
    before = bundle()
    assert_ownership_change(before, bundle(replace(CPP, include_roots=CPP.include_roots[::-1])))
    for field in ("include_roots", "quote_roots", "system_roots"):
        assert_ownership_change(before, bundle(changed_profile(**{field: getattr(PROFILE, field)[::-1]})))


@pytest.mark.parametrize("cpp", [
    replace(CPP, include_roots=()), replace(CPP, search=()),
    replace(CPP, search=(PROFILE, replace(PROFILE, id="server"))),
    changed_profile(id="server"), changed_profile(from_globs=(SRC,)),
    changed_profile(include_roots=("z",)), changed_profile(entry_root=None), changed_profile(entry_root="a"),
    changed_profile(quote_roots=("q1", "q2", "z"), include_roots=("a",)),
    replace(CPP, internal_headers=("private/**",)), replace(CPP, external_headers=("sdk/**",)),
    replace(CPP, generated_headers=("Foo.generated.h",)), replace(CPP, uht_generated_headers=True),
])
def test_every_ownership_change_is_bidirectionally_loose(cpp):
    assert_ownership_change(bundle(), bundle(cpp))


def test_activation_and_removal():
    assert_ownership_change(bundle(None, ()), bundle())


@pytest.fixture
def repo(tmp_path):
    return tmp_path / "repo"


def test_reordered_search_selectors_and_defaults_change_only_raw_pins(repo):
    cpp = replace(CPP, generated_headers=("a.h", "z.h"), search=(PROFILE, CppSearch("server", (SRC,), ())))
    original = config(cpp, (replace(RULE, from_globs=PROFILE.from_globs),))
    top, rest = original.split("[[layers.cpp.search]]", 1)
    desktop, rest = rest.split("[[layers.cpp.search]]")
    server, rules = rest.split("[[layers.forbid]]")
    alternate = (
        top.replace('"a.h", "z.h"', '"z.h", "a.h"') + "uht_generated_headers = false\n"
        + "[[layers.cpp.search]]" + server + "quote_roots = []\nsystem_roots = []\n"
        + "[[layers.cpp.search]]" + desktop + "[[layers.forbid]]" + rules
        + "except_from = []\n"
    ).replace('"src/app.cpp", "src/shared.cpp"', '"src/shared.cpp", "src/app.cpp"')
    git_init_and_commit(repo, {CONFIG_REL: original})
    before = load_policy_from_worktree(repo)
    assert write_local_policy_pin(repo)
    (repo / CONFIG_REL).write_text(alternate)
    after = load_policy_from_worktree(repo)
    assert not before.errors and not after.errors
    assert before.config == after.config
    assert before.digest != after.digest
    assert policy_scan_matches(before.config, after.config, None)
    diff = diff_policies(before, after, changed_policy_files=(CONFIG_REL,))
    assert not diff.loosened and not diff.tightened and diff.changed_files == (CONFIG_REL,)
    drift, = verify_local_policy_pin(repo)
    assert (drift.file, drift.rule) == (CONFIG_REL, "goodfence-policy-drift")


@pytest.mark.parametrize("active", [False, True])
def test_compression_changes_scan_inputs_and_authority(active):
    old = bundle() if active else bundle(None, ())
    new = replace(old, config=replace(old.config, compression="warn"))
    assert not policy_scan_matches(old.config, new.config, None)
    assert not policy_scan_matches(new.config, old.config, "cpp")
    assert diff_policies(old, new).tightened and not diff_policies(old, new).loosened
    assert diff_policies(new, old).loosened and not diff_policies(new, old).tightened


def test_provable_exception_narrowing_and_rule_changes():
    base = bundle()
    narrow = bundle(rules=(replace(RULE, except_from=(SRC,)),))
    wide = bundle(rules=(replace(RULE, except_from=("src/**",)),))
    extra = bundle(rules=(RULE, EXTRA))
    for before, after in ((wide, narrow), (narrow, base), (base, extra)):
        assert diff_policies(before, after).tightened and not diff_policies(before, after).loosened
        assert diff_policies(after, before).loosened
        assert not policy_scan_matches(before.config, after.config, None)
    unproved = bundle(rules=(replace(RULE, except_from=("src/a*.cpp",)),))
    different = bundle(rules=(replace(RULE, except_from=("src/*p.cpp",)),))
    assert diff_policies(unproved, different).loosened
    protected = bundle(protected_globs=("build.json",))
    assert diff_policies(base, protected).loosened and diff_policies(protected, base).loosened
    reason = bundle(rules=(replace(RULE, reason="Clarify."),))
    assert policy_scan_matches(base.config, reason.config, None)
    assert not diff_policies(base, reason).loosened


def init(repo, rules=(RULE,)):
    files = {
        CONFIG_REL: config(rules=rules), SRC: "", "secret/key.h": "", "other/data.h": "",
        "CMakeLists.txt": "project(x)", "compile_commands.json": "[]",
    }
    for root in PROFILE.quote_roots + PROFILE.include_roots + PROFILE.system_roots:
        files[root + "/keep"] = ""
    git_init_and_commit(repo, files)
    assert cli.cmd_init(repo, None) == 0
    git_commit_all(repo, "Seed baseline")
    git_run(repo, "checkout", "-b", "change")


def check(repo, ci=True):
    result = policy.evaluate_policy_check(repo, None, target_ref="main", ci_mode=ci, as_of=date(2026, 12, 11))
    assert not result.fatal_error
    return result


@pytest.mark.parametrize("ci", [True, False])
@pytest.mark.parametrize("other", [None, SRC, "compile_commands.json", "CMakeLists.txt", "src/fallback.cpp"])
def test_generated_claim_requires_isolated_review(repo, other, ci):
    init(repo)
    (repo / CONFIG_REL).write_text(config(replace(CPP, generated_headers=("version.h",))))
    if other:
        (repo / other).write_text("int version;")
    git_commit_all(repo, "Declare a generated header")
    result = check(repo, ci)
    assert [f.rule for f in result.findings] == ([MIXED] if other else [])
    assert any("OWNER REVIEW REQUIRED" in n and "layers.cpp" in n for n in result.notices) == (other is None)


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_root_swap_beside_code_fails_in_each_format(repo, capsys, fmt):
    init(repo)
    (repo / CONFIG_REL).write_text(config(changed_profile(include_roots=("a", "z"))))
    (repo / SRC).write_text("int x;")
    git_commit_all(repo, "Swap slots and edit importer")
    capsys.readouterr()
    assert cli.main(["check", "--root", str(repo), "--target", "main", "--ci", "--format", fmt]) == 1
    output = capsys.readouterr().out
    if fmt == "text":
        assert MIXED in output
    elif fmt == "json":
        assert [f["rule"] for f in json.loads(output)["findings"]] == [MIXED]
    else:
        assert [f["ruleId"] for f in json.loads(output)["runs"][0]["results"]] == [MIXED]


def test_build_inputs_change_without_policy_diff(repo):
    init(repo)
    before = load_policy_from_worktree(repo)
    (repo / "compile_commands.json").write_text("not a database")
    (repo / "CMakeLists.txt").write_text("project(y)")
    git_commit_all(repo, "Edit build only")
    assert load_policy_from_worktree(repo).digest == before.digest
    result = check(repo)
    assert not result.findings and not result.notices


def test_prospective_tightening_scans_both_policies_and_unions_findings(repo, monkeypatch):
    init(repo)
    (repo / CONFIG_REL).write_text(config(rules=(RULE, EXTRA)))
    (repo / SRC).write_text('#include "../secret/key.h"\n#include "../other/data.h"\n')
    git_commit_all(repo, "Add a rule and violate both")
    scans = []
    scan = policy._scan_for_policy

    def record(repo, cfg, *args, **kwargs):
        scans.append((tuple(r.id for r in cfg.layer_rules), kwargs["tree_oid"]))
        return scan(repo, cfg, *args, **kwargs)

    monkeypatch.setattr(policy, "_scan_for_policy", record)
    result = check(repo)
    assert sorted(ids for ids, _ in scans) == [("boundary",), ("boundary", "second")]
    assert scans[0][1] and scans[0][1] == scans[1][1]
    assert sorted((f.rule, json.loads(f.symbol)[0]) for f in result.findings) == [
        (FORBIDDEN, "boundary"), (FORBIDDEN, "second"),
    ]
    assert any("TIGHTENED" in n and "second" in n for n in result.notices)


def test_tightening_on_prospective_merge_sees_target_tip(repo):
    init(repo)
    (repo / CONFIG_REL).write_text(config(rules=(RULE, EXTRA)))
    git_commit_all(repo, "Forbid other")
    git_run(repo, "checkout", "main")
    (repo / SRC).write_text('#include "../other/data.h"\n')
    git_commit_all(repo, "Independent new include")
    git_run(repo, "checkout", "change")
    failure, = check(repo).findings
    assert failure.rule == FORBIDDEN and json.loads(failure.symbol)[0] == EXTRA.id


@pytest.mark.parametrize("adding", [False, True])
def test_target_and_proposed_exception_partitions(repo, adding):
    exempt = replace(RULE, except_from=(SRC,))
    init(repo, (RULE if adding else exempt,))
    (repo / CONFIG_REL).write_text(config(rules=(exempt if adding else RULE,)))
    (repo / SRC).write_text("int x;")
    (repo / "CMakeLists.txt").write_text("project(y)")
    git_commit_all(repo, "Change exception and mix paths")
    result = check(repo)
    assert {f.file for f in result.findings if f.rule == MIXED} == ({SRC, CONFIG_REL} if adding else {SRC})


@pytest.mark.parametrize("rel", [
    ".GoodFence/config.toml", ".goodfence/Config.toml", ".goodfence/VARIANTS.toml",
    ".goodfence/waivers.toml/child", ".goodfence/Baseline.toml/child", ".goodfence",
])
def test_alias_and_directory_shapes_rejected_in_both_snapshots(repo, rel):
    oid = git_init_and_commit(repo, {rel: ""})
    tree, error = check_tree_policy_aliases(repo, oid)
    assert not error
    for findings in (tree, check_worktree_policy_aliases(repo)):
        assert findings and {f.rule for f in findings} == {"goodfence-policy-alias"}


def test_only_four_files_can_be_policy_and_symlinks_are_refused(repo):
    assert POLICY_FILE_SET == {f".goodfence/{name}.toml" for name in ("config", "baseline", "waivers", "variants")}
    git_init_and_commit(repo, {"compile_commands.json": "[]"})
    (repo / ".goodfence").mkdir()
    for rel in POLICY_FILE_SET:
        (repo / rel).symlink_to("../compile_commands.json")
    oid = git_commit_all(repo, "Nonregular policy")
    tree, error = check_tree_policy_aliases(repo, oid)
    assert not error
    for findings in (tree, check_worktree_policy_aliases(repo)):
        assert {f.file for f in findings} == POLICY_FILE_SET


def test_config_pin_uses_read_descriptor_during_replacement(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {CONFIG_REL: config()})
    assert write_local_policy_pin(repo)
    restore = tmp_path / "restore"
    path = repo / CONFIG_REL
    path.rename(restore)
    changed = changed_profile(entry_root="a")
    path.write_text(config(changed))
    original_open = os.open

    def swap(name, flags, *args, **kwargs):
        fd = original_open(name, flags, *args, **kwargs)
        if name == path.name and restore.exists():
            restore.replace(path)
        return fd

    monkeypatch.setattr(os, "open", swap)
    snapshot = {}
    read = load_policy_from_worktree(repo, pin_snapshot=snapshot)
    assert read.config.cpp == changed and path.read_text() == config()
    drift, = verify_local_policy_pin(repo, current=snapshot)
    assert drift.rule == "goodfence-policy-drift" and drift.file == CONFIG_REL


def test_rename_transports_debt_and_waiver_without_rewriting_search():
    debt = LayerKey("boundary", "cpp", SRC, "path", "secret/key.h")
    waiver = replace(debt, target="secret/old.h")
    value = _build_policy_bundle({
        CONFIG_REL: config(),
        BASELINE_REL: format_baseline_toml([], {}, {}, layer_edges=[debt]),
        WAIVERS_REL: f'''schema = 1
[[waiver]]
id = "old"
rule = "{FORBIDDEN}"
symbol = {toml_str(waiver.canonical_json())}
reason = "Legacy"
expires = "2027-01-01"
''',
    })
    assert not value.errors
    moved = "src/new.cpp"
    after, mapping = transport_layer_policy(value, {SRC: moved})
    assert after.config.cpp == CPP
    assert after.layer_edges == {replace(debt, source=moved)}
    assert after.waivers_raw[0]["symbol"] == replace(waiver, source=moved).canonical_json()
    assert mapping[debt] == replace(debt, source=moved)
