"""Semantic authority and Unity ownership transitions across real Git snapshots."""

from dataclasses import dataclass, field, replace
import hashlib
import json

import pytest

from goodfence import policy
from goodfence.baseline import BASELINE_REL, format_baseline_toml
from goodfence.config import CONFIG_REL, GoodfenceConfig, format_config
from goodfence.engine_config import Assembly, Csharp, EngineOptions, Gdshader, Hlsl, Mount, Package, Search, Wgsl
from goodfence.layer_config import LAYER_RULE_INTEGRITY
from goodfence.layers import LayerSnapshot
from goodfence.model import LEGACY_DETECTOR, LayerKey, LayerRule, ScanSnapshot
from goodfence.policy_diff import (
    _build_policy_bundle, diff_policies, layer_rules_equivalent, policy_scan_matches, resolver_equal,
)
from tests._kit import git_commit_all, git_init_and_commit, git_run

MIXED = "goodfence-policy-mixed"
RULE = LayerRule("manual", ("csharp",), ("Assets/**",), ("Tools/**",), (), (), True, "Boundary.")
UNITY = EngineOptions(csharp=Csharp(unity=True))
BASELINE = format_baseline_toml([], {}, {})
SCRIPT = "Assets/Game/Å.g.cs"
MARKER = "Assets/Game/Game.asmdef"
RUNTIME = '{"name":"Game"}'
EDITOR = '{"name":"Game","includePlatforms":["Editor"]}'
PREFIX = "# goodfence-unity-transition-sha256="


def config(rule=RULE, **kwargs):
    return format_config(mode="team", target="main", languages=("csharp",), engine=UNITY,
                         layer_rules=(rule,), **kwargs)


def diff(a, b):
    empty = _build_policy_bundle({})
    return diff_policies(replace(empty, config=a), replace(empty, config=b))


def tighter(before, after):
    forward, back = diff(before, after), diff(after, before)
    assert forward.tightened and not forward.loosened
    assert back.loosened and not back.tightened


@pytest.mark.parametrize("lang", ["wgsl", "hlsl", "gdshader"])
def test_shader_coverage_and_rule(lang):
    original = GoodfenceConfig(languages=("csharp",))
    extended = replace(original, languages=("csharp", lang))
    tighter(original, extended)
    tighter(extended, replace(extended, layer_rules=(replace(RULE, langs=(lang,)),)))


@pytest.mark.parametrize("lhs,rhs", [
    (replace(RULE, from_globs=("Assets/A.cs",)), RULE),
    (replace(RULE, to_globs=("Tools/B.cs",)), RULE),
    (replace(RULE, except_from=("Assets/**",)), replace(RULE, except_from=("Assets/A.cs",))),
    (replace(RULE, from_role="editor"), RULE),
    (replace(RULE, to_role="tests"), RULE),
    (replace(RULE, waivable=True), RULE),
])
def test_positive_and_exception_selectors_roles_waivability(lhs, rhs):
    a, b = (GoodfenceConfig(engine=UNITY, layer_rules=(rule,)) for rule in (lhs, rhs))
    tighter(a, b)
    assert policy_scan_matches(a, b, None) == lhs.waivable
    assert layer_rules_equivalent(lhs, rhs) == lhs.waivable


@pytest.mark.parametrize("left,right", [
    (RULE, replace(RULE, to_globs=(), to_external=("ns:System",))),
    (RULE, replace(RULE, from_globs=("Other/**",))),
    (replace(RULE, from_role="editor"), replace(RULE, from_role="tests")),
    (replace(RULE, to_role="runtime"), replace(RULE, to_role="editor")),
])
def test_unproved_coverage_or_changed_filter_is_loose(left, right):
    a, b = (GoodfenceConfig(engine=UNITY, layer_rules=(r,)) for r in (left, right))
    assert diff(a, b).loosened and diff(b, a).loosened
    assert not layer_rules_equivalent(left, right) and not policy_scan_matches(a, b, None)


def test_independent_tightening_exact_debt_and_neutral_spelling():
    a = _build_policy_bundle({CONFIG_REL: config(), BASELINE_REL: BASELINE})
    b = _build_policy_bundle({CONFIG_REL: config(replace(RULE, reason="Clarified.")).replace("true", " true")})
    assert not a.errors and not b.errors
    assert policy_scan_matches(a.config, b.config, None)
    assert not diff(a.config, b.config).tightened and not diff(a.config, b.config).loosened
    tighter(a.config, replace(a.config, compression="warn"))
    change = diff(a.config, replace(a.config, engine=EngineOptions(), compression="warn"))
    assert change.tightened and change.loosened
    edge = LayerKey(RULE.id, "csharp", SCRIPT, "path", "Tools/T.cs")
    debt = replace(a, layer_edges=frozenset({edge}))
    assert diff_policies(debt, a).tightened and not diff_policies(debt, a).loosened
    assert diff_policies(a, debt).loosened and not diff_policies(a, debt).tightened


@pytest.mark.parametrize("lang,option", [
    ("wgsl", Wgsl("shaders")), ("wgsl", Wgsl(package=(Package("foo", "lib"),))),
    ("wgsl", Wgsl(external_packages=("util",))),
    ("hlsl", Hlsl(("src", "lib"))), ("hlsl", Hlsl(external_includes=("sdk/**",))),
    ("hlsl", Hlsl(search=(Search("gpu", ("game/**",), ("lib",), ("private",)),))),
    ("hlsl", Hlsl(mount=(Mount("/Plugin", "src"),))),
    ("gdshader", Gdshader("game")), ("csharp", Csharp(True)),
    ("csharp", Csharp(external_namespaces=("Example",))),
    ("csharp", Csharp(external_assemblies=(Assembly("Game", "a" * 32),))),
])
def test_resolver_is_bidirectionally_loose_and_language_specific(lang, option):
    a = GoodfenceConfig(languages=(lang,), layer_rules=(replace(RULE, langs=(lang,)),))
    b = replace(a, engine=EngineOptions(**{lang: option}))
    for left, right in ((a, b), (b, a)):
        assert any(f"layers.{lang}" in reason for reason in diff(left, right).loosened)
        assert not policy_scan_matches(left, right, None)
        for key in ("cpp", "wgsl", "hlsl", "gdshader", "csharp", "rust", "python", "jsts"):
            assert resolver_equal(left, right, key) == (key != lang)


def test_unknown_fields_are_closed_including_missing_and_compare_false():
    @dataclass(frozen=True)
    class NextRule(LayerRule):
        future: int | None = field(default=None, compare=False)

    @dataclass(frozen=True)
    class NextConfig(GoodfenceConfig):
        future: int | None = field(default=None, compare=False)

    rule = NextRule(RULE.id, RULE.langs, RULE.from_globs, RULE.to_globs, (), (), True, RULE.reason)
    current = GoodfenceConfig(layer_rules=(RULE,))
    future = replace(current, layer_rules=(rule,))
    for a, b in (
        (current, future), (future, replace(current, layer_rules=(replace(rule, future=1),))),
        (GoodfenceConfig(), NextConfig()), (NextConfig(), NextConfig(future=1)),
        (current, replace(current, schema=2)),
    ):
        for left, right in ((a, b), (b, a)):
            assert diff(left, right).loosened
            assert not policy_scan_matches(left, right, None)
    assert not layer_rules_equivalent(RULE, rule)


@pytest.mark.parametrize("body", [
    "[layers.wgsl]\npackage_root=1", "[layers.hlsl]\nbroken =", "[[layers.gdshader]]",
    "layers = { csharp = {unity = 0} }", "[[layers.forbid]]\nfrom_role='bad'",
    "[[layers.forbid]]\nto_role = ", "[[layers.forbid]]\nlangs=['wgsl']",
])
def test_malformed_authority(body):
    result = _build_policy_bundle({CONFIG_REL: body})
    assert {f.rule for f in result.errors} == {"goodfence-baseline-invalid", LAYER_RULE_INTEGRITY}


@pytest.fixture
def scans(monkeypatch):
    calls = []

    def scan(repo, cfg, cli_langs, *, tree_oid):
        calls.append((cfg, tree_oid))
        return ScanSnapshot(), {}, None

    monkeypatch.setattr(policy, "_scan_for_policy", scan)
    return calls


def init(repo, text=None, marker=RUNTIME, baseline=BASELINE):
    files = {CONFIG_REL: text or config(), BASELINE_REL: baseline, SCRIPT: "class A {}\n"}
    if marker is not None:
        files[MARKER] = marker
    target = git_init_and_commit(repo, files)
    git_run(repo, "checkout", "-b", "feature")
    return target


def check(repo, ci=True, **kwargs):
    if ci:
        git_commit_all(repo, "Prospective")
    result = policy.evaluate_policy_check(repo, None, target_ref="main", ci_mode=ci, **kwargs)
    assert not result.fatal_error
    return result


def receipt(target, paths=(MARKER, SCRIPT)):
    rows = [[p, p, ["runtime"], []] for p in paths]
    return digest(target, rows)


def digest(target, rows):
    payload = json.dumps(["unity-transition/1", target, rows], separators=(",", ":"))
    return PREFIX + hashlib.sha256(payload.encode()).hexdigest()


@pytest.mark.parametrize("ci", [True, False])
@pytest.mark.parametrize("variant", ["missing", "stale", "uppercase", "malformed", "valid"])
def test_transition_receipt(tmp_path, scans, ci, variant, monkeypatch):
    original = config().replace("\n", "\r\n")
    target = init(tmp_path, original)
    (tmp_path / MARKER).write_text(EDITOR)
    line = receipt(target)
    if variant != "missing":
        value = {"stale": receipt("0" * 40), "uppercase": PREFIX + "A" * 64, "malformed": PREFIX + "?"}
        (tmp_path / CONFIG_REL).write_bytes((value.get(variant, line) + "\r\n" + original).encode())
    reads = []
    read = LayerSnapshot.read_bytes

    def track(self, path):
        reads.append(path)
        return read(self, path)

    monkeypatch.setattr(LayerSnapshot, "read_bytes", track)
    monkeypatch.setattr(LayerSnapshot, "source_bytes", lambda *args: pytest.fail("script read"))
    result = check(tmp_path, ci)
    assert reads == [MARKER, MARKER]
    if variant == "valid":
        assert not result.findings and scans
        assert any("[OWNER REVIEW REQUIRED]" in n and MARKER in n and "runtime" in n for n in result.notices)
    else:
        failure, = result.findings
        assert failure.rule == LAYER_RULE_INTEGRITY and line in failure.expected


def test_bootstrap_resolver_activation_requires_isolation(tmp_path, scans):
    git_init_and_commit(tmp_path, {SCRIPT: ""})
    git_run(tmp_path, "checkout", "-b", "feature")
    (tmp_path / ".goodfence").mkdir()
    (tmp_path / CONFIG_REL).write_text(config())
    (tmp_path / BASELINE_REL).write_text(BASELINE)
    (tmp_path / MARKER).write_text(RUNTIME)
    assert MIXED in {f.rule for f in check(tmp_path).findings}


@pytest.mark.parametrize("edit", ["source", "other", "baseline", "policy", "extra-byte", "outside", "unrelated-move"])
def test_loss_requires_isolation(tmp_path, scans, edit):
    original = config()
    target = init(tmp_path, original)
    (tmp_path / MARKER).write_text(EDITOR)
    body = original
    if edit == "policy":
        body = config(replace(RULE, waivable=True))
    elif edit == "extra-byte":
        body += "\n"
    elif edit == "source":
        (tmp_path / SCRIPT).write_text("class B {}")
    elif edit == "baseline":
        (tmp_path / BASELINE_REL).write_text(BASELINE + "\n")
    elif edit == "outside":
        (tmp_path / "Other.asmdef").write_text(RUNTIME)
    elif edit == "unrelated-move":
        (tmp_path / SCRIPT).rename(tmp_path / "Assets/Player.cs")
    else:
        (tmp_path / "README.md").write_text("unrelated")
    (tmp_path / CONFIG_REL).write_text(receipt(target) + "\n" + body)
    assert MIXED in {f.rule for f in check(tmp_path).findings}


@pytest.mark.parametrize("old_receipt", [False, True])
def test_no_loss_additions_reference_edits_and_deletions_need_no_receipt(tmp_path, scans, old_receipt):
    text = (PREFIX + "1" * 64 + "\n" if old_receipt else "") + config()
    init(tmp_path, text)
    (tmp_path / MARKER).write_text('{"name":"Game","references":["Tools"]}')
    (tmp_path / "Assets/Tools.asmdef").write_text('{"name":"Tools"}')
    (tmp_path / SCRIPT).unlink()
    (tmp_path / "Assets/New.cs").write_text("class New {}")
    result = check(tmp_path)
    assert not result.findings and not any("OWNER REVIEW" in n for n in result.notices)


def test_replace_prior_receipt_and_continue_both_case_c_evaluations(tmp_path, scans, monkeypatch):
    original = config()
    target = init(tmp_path, PREFIX + "1" * 64 + "\n" + original)
    (tmp_path / MARKER).write_text(EDITOR)
    (tmp_path / CONFIG_REL).write_text(receipt(target) + "\n" + original)
    (tmp_path / (SCRIPT + ".meta")).write_text("ordinary sidecar")
    evaluations = []
    evaluate = policy.evaluate_snapshot_against_policy

    def record(*args, **kwargs):
        evaluations.append(kwargs["include_policy_state_findings"])
        return evaluate(*args, **kwargs)

    monkeypatch.setattr(policy, "evaluate_snapshot_against_policy", record)
    result = check(tmp_path)
    assert not result.findings and evaluations == [True, False]
    assert len(scans) == 1 and scans[0][1]


@pytest.mark.parametrize("ci", [True, False])
@pytest.mark.parametrize("acknowledge", [True, False])
def test_identical_unique_relocation_independent_of_transport(tmp_path, scans, ci, acknowledge):
    target = init(tmp_path, marker=None)
    new = "Assets/Editor/Player.cs"
    (tmp_path / new).parent.mkdir()
    git_run(tmp_path, "mv", SCRIPT, new)
    line = digest(target, [[SCRIPT, new, ["runtime"], []]])
    if acknowledge:
        (tmp_path / CONFIG_REL).write_text(line + "\n" + config())
    result = check(tmp_path, ci, apply_rename_map=False)
    if acknowledge:
        assert not result.findings
        assert any(SCRIPT in n and new in n for n in result.notices)
    else:
        failure, = result.findings
        assert failure.rule == LAYER_RULE_INTEGRITY and failure.expected == line


def test_inexact_unique_relocation_is_mixed(tmp_path, scans):
    init(tmp_path, marker=None)
    src = "".join(f"// source line {i}\n" for i in range(100))
    (tmp_path / SCRIPT).write_text(src)
    target = git_commit_all(tmp_path, "long file")
    git_run(tmp_path, "branch", "-f", "main", target)
    new = "Assets/Editor/Player.cs"
    (tmp_path / new).parent.mkdir()
    (tmp_path / SCRIPT).unlink()
    (tmp_path / new).write_text(src + "// changed\n")
    assert MIXED in {f.rule for f in check(tmp_path).findings}


@pytest.mark.parametrize("role", ["editor", "tests"])
def test_sensitive_destination_loss_without_role_predicates(tmp_path, scans, role):
    target = init(tmp_path, marker=json.dumps({"name": f"Game.{role.title()}"}))
    (tmp_path / MARKER).write_text(RUNTIME)
    expected = digest(target, [[p, p, [], [role]] for p in (MARKER, SCRIPT)])
    failure, = check(tmp_path).findings
    assert failure.rule == LAYER_RULE_INTEGRITY and failure.expected == expected


def test_target_predicates_protect_additional_roles_in_both_directions(tmp_path, scans):
    text = config(replace(RULE, from_role="default", to_role="default"))
    target = init(tmp_path, text, marker=None)
    (tmp_path / MARKER).write_text(RUNTIME)
    expected = digest(target, [[SCRIPT, SCRIPT, ["default"], ["default"]]])
    failure, = check(tmp_path).findings
    assert failure.rule == LAYER_RULE_INTEGRITY and failure.expected == expected


def test_metadata_verification_rejects_changed_worktree(tmp_path, scans, monkeypatch):
    init(tmp_path)
    verify = LayerSnapshot.verify

    def race(snapshot):
        if snapshot.tree_oid is None:
            (tmp_path / MARKER).write_text(EDITOR)
        verify(snapshot)

    monkeypatch.setattr(LayerSnapshot, "verify", race)
    result = policy.evaluate_policy_check(tmp_path, None, target_ref="main")
    assert result.fatal_error and not scans


@pytest.mark.parametrize("change", ["isolated", "mixed", "invalid", "policy"])
def test_invalid_target_metadata_requires_isolated_reviewed_repair(tmp_path, scans, change):
    init(tmp_path, marker="{")
    (tmp_path / MARKER).write_text("[]" if change == "invalid" else RUNTIME)
    if change == "mixed":
        (tmp_path / SCRIPT).write_text("// unrelated")
    if change == "policy":
        (tmp_path / CONFIG_REL).write_text(config() + "# unrelated\n")
    result = check(tmp_path)
    if change == "isolated":
        assert not result.findings and scans
        assert any("OWNER REVIEW REQUIRED" in n and "repair" in n for n in result.notices)
    else:
        assert {f.rule for f in result.findings} == {LAYER_RULE_INTEGRITY if change == "invalid" else MIXED}


@pytest.mark.parametrize("ci", [False, True])
@pytest.mark.parametrize("bad", [b"\xff", b"not TOML"])
def test_protected_engine_error_survives_destroyed_config(tmp_path, scans, ci, bad):
    init(tmp_path)
    (tmp_path / CONFIG_REL).write_bytes(bad)
    failures = check(tmp_path, ci).findings
    assert not scans
    assert any(f.rule == LAYER_RULE_INTEGRITY and "csharp" in f.symbol for f in failures)


def test_layer_free_repair_resets_engine(tmp_path, scans):
    legacy = format_baseline_toml([], {}, {}, detector=LEGACY_DETECTOR)
    init(tmp_path, baseline=legacy)
    (tmp_path / ".goodfence/waivers.toml").write_text("[broken")
    bad = git_commit_all(tmp_path, "invalid protected waiver")
    git_run(tmp_path, "branch", "-f", "main", bad)
    (tmp_path / ".goodfence/waivers.toml").unlink()
    (tmp_path / BASELINE_REL).write_text(BASELINE)
    result = check(tmp_path)
    assert not result.findings
    assert scans[0][0].engine == UNITY
    cfg, tree = scans[1]
    assert not cfg.layer_rules and cfg.cpp is None and cfg.engine == EngineOptions()
    assert tree == scans[0][1]


def test_both_policies_require_language_coverage_before_guard(tmp_path, scans):
    init(tmp_path)
    (tmp_path / CONFIG_REL).write_text(format_config(mode="team", languages=("python",)))
    git_commit_all(tmp_path, "Remove C#")
    result = policy.evaluate_policy_check(tmp_path, "py", target_ref="main", ci_mode=True)
    assert "omits required layer" in result.fatal_error and not scans


@pytest.mark.parametrize("ci", [False, True])
def test_reordered_lines_are_not_byte_identical_despite_r100(tmp_path, ci, scans):
    init(tmp_path, marker=None)
    (tmp_path / SCRIPT).write_text("// first\n// second\n")
    target = git_commit_all(tmp_path, "two lines")
    git_run(tmp_path, "branch", "-f", "main", target)
    new = "Assets/Editor/Player.cs"
    (tmp_path / new).parent.mkdir()
    git_run(tmp_path, "mv", SCRIPT, new)
    (tmp_path / new).write_text("// second\n// first\n")
    git_run(tmp_path, "add", new)
    line = digest(target, [[SCRIPT, new, ["runtime"], []]])
    (tmp_path / CONFIG_REL).write_text(line + "\n" + config())
    assert MIXED in {f.rule for f in check(tmp_path, ci).findings}


def test_case_variant_metadata_repair(tmp_path, scans):
    init(tmp_path)
    git_run(tmp_path, "mv", MARKER, "Assets/Game/GAME.ASMDEF")
    tip = git_commit_all(tmp_path, "incorrect suffix")
    git_run(tmp_path, "branch", "-f", "main", tip)
    git_run(tmp_path, "mv", "Assets/Game/GAME.ASMDEF", MARKER)
    result = check(tmp_path)
    assert not result.findings and any("OWNER REVIEW REQUIRED" in line for line in result.notices)


def test_isolated_bootstrap_requests_review(tmp_path, scans):
    git_init_and_commit(tmp_path, {SCRIPT: "", MARKER: RUNTIME})
    git_run(tmp_path, "checkout", "-b", "feature")
    (tmp_path / ".goodfence").mkdir()
    (tmp_path / CONFIG_REL).write_text(config())
    (tmp_path / BASELINE_REL).write_text(BASELINE)
    result = check(tmp_path)
    assert not result.findings
    assert any("OWNER REVIEW REQUIRED" in n and "layers.csharp" in n for n in result.notices)


@pytest.mark.parametrize("ci", [False, True])
def test_malformed_other_language_also_reports_target_authority(tmp_path, scans, ci):
    init(tmp_path)
    (tmp_path / CONFIG_REL).write_text("[layers.wgsl]\ninvalid =")
    findings = check(tmp_path, ci).findings
    assert {json.loads(f.symbol)[1] for f in findings if f.rule == LAYER_RULE_INTEGRITY} == {"wgsl", "csharp"}


def test_local_pin_cannot_replace_transition_receipt(tmp_path, scans):
    repo = tmp_path / "repo"
    text = config().replace('mode = "team"', 'mode = "local"')
    target = init(repo, text)
    assert policy.write_local_policy_pin(repo)
    (repo / MARKER).write_text(EDITOR)
    failure, = check(repo, False).findings
    assert failure.rule == LAYER_RULE_INTEGRITY
    (repo / CONFIG_REL).write_text(receipt(target) + "\n" + text)
    assert {f.rule for f in check(repo, False).findings} == {"goodfence-policy-drift"}
    assert policy.write_local_policy_pin(repo)
    assert not check(repo, False).findings


def test_cli_prints_expected_receipt(tmp_path, capsys, scans):
    from goodfence import cli

    target = init(tmp_path)
    (tmp_path / MARKER).write_text(EDITOR)
    git_commit_all(tmp_path, "Change roles")
    assert cli.main(["check", "--ci", "--root", str(tmp_path), "--target", "main"]) == 1
    output = capsys.readouterr().out
    assert receipt(target) in output and LAYER_RULE_INTEGRITY in output


@pytest.mark.parametrize("mixed", [True, False])
def test_deactivation_remains_policy_only(tmp_path, mixed, scans):
    init(tmp_path)
    (tmp_path / CONFIG_REL).write_text(format_config(
        mode="team", target="main", languages=("csharp",), layer_rules=(RULE,),
    ))
    if mixed:
        (tmp_path / SCRIPT).write_text("class B {}")
    result = check(tmp_path)
    if mixed:
        assert {f.rule for f in result.findings} == {MIXED}
    else:
        assert not result.findings and any("OWNER REVIEW REQUIRED" in n for n in result.notices)


def test_changed_resolver_with_rule_tightening_keeps_both_reasons():
    a = GoodfenceConfig(engine=UNITY, layer_rules=(replace(RULE, from_role="runtime"),))
    b = replace(a, engine=EngineOptions(), layer_rules=(RULE,))
    change = diff(a, b)
    assert any("layers.csharp" in item for item in change.loosened)
    assert any("from_role" in item for item in change.tightened)
