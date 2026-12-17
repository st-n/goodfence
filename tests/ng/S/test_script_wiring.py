"""Exercise both frozen scanner entry points with populated scanner results."""

from dataclasses import replace

import pytest

from goodfence.config import GoodfenceConfig, format_config, parse_config
from goodfence.langs import registry
from goodfence.langs._script_common import (
    BypassHit, FunctionSpan, Match, ParseLimit, ScriptFacts, SuppressionHit, snapshot_lookup,
)
from goodfence.script_config import ScriptConfig, diff_scripts
from goodfence.script_ratchet import BYPASS, PARSE, TRAP, WIDE, ScriptDiff, evaluate_scripts
from goodfence.waivers import NON_WAIVABLE_RULES


def test_auto_and_config_roundtrip():
    assert {"powershell", "shell"}.isdisjoint(registry.resolve_langs("auto"))
    script = ScriptConfig(("just verify",), ("scripts/lib",), ("SC1091",), 200, 400)
    refs = ("refs/heads/gh-pages",)
    text = format_config(languages=("shell", "powershell"), shell=script,
                         powershell=script, allow_orphan_refs=refs)
    cfg, err = parse_config(text)
    assert err is None
    assert cfg.shell == cfg.powershell == script
    assert cfg.allow_orphan_refs == refs
    assert {BYPASS, PARSE, WIDE, "goodfence-test-skip-added"} <= NON_WAIVABLE_RULES
    assert "goodfence-function-size-limit" not in NON_WAIVABLE_RULES


@pytest.mark.parametrize("section", [
    "[shell]\nfunction_warn_lines=1", "[powershell]\nfunction_fail_lines=3",
    "[shell]\nfunction_warn_lines=2\nfunction_fail_lines=1",
    "[shell]\nsource_roots=['../foo']", "[powershell]\ngate_commands=['']",
    "[hooks]\nallow_orphan_refs=['refs/heads/*']", "[hooks]\nallow_orphan_refs=['main']",
    "[powershell]\nunknown=true", "[shell]\nfunction_warn_lines=true\nfunction_fail_lines=2",
])
def test_bad_scripts(section):
    assert parse_config("schema=1\n" + section)[1]


def test_direction_of_gate_limits_and_permissions():
    left = GoodfenceConfig()
    tight = replace(left, shell=ScriptConfig(("just verify",), function_warn_lines=2, function_fail_lines=4))
    for old, new in ((left, tight), (replace(left, allow_orphan_refs=("refs/heads/x",)), left),
                     (replace(left, powershell=ScriptConfig(allow_suppressions=("wide",))), left)):
        loose, tightened = [], []
        diff_scripts(old, new, loose, tightened)
        assert tightened and not loose
        diff_scripts(new, old, loose, [])
        assert loose


def test_exact_lookup_wins_over_folded_collision():
    names = ["X.psd1", "x.psd1", "Y.ps1"]
    lookup = snapshot_lookup(names, insensitive=True)
    assert lookup("x.psd1") == Match.one("x.psd1")
    assert lookup("X.PSD1") == Match.MANY
    assert lookup("y.ps1") == Match.one("Y.ps1")
    assert snapshot_lookup(names, insensitive=False)("y.ps1") == Match.NONE


def bypass(fn, stmt):
    return BypassHit(2, "or-noop", "pytest", fn, stmt)


def evaluate(monkeypatch, cfg, lang, old, new, facts):
    def scanner(raw, path, config, lookup):
        assert config == getattr(cfg, lang)
        return facts[raw.decode()]

    monkeypatch.setattr(registry.SCRIPT_SCANNERS[lang], "scan", scanner)
    snap = registry.scan_files(new, config=cfg)
    return list(evaluate_scripts(snap, cfg, ScriptDiff({}, old), new, None, registry.SCRIPT_SCANNERS))


@pytest.mark.parametrize("lang,ext", [("shell", "bash"), ("powershell", "psm1")])
def test_bypass_multiset_uses_function_then_statement_and_cancels_one_move(monkeypatch, lang, ext):
    cfg = GoodfenceConfig(languages=(lang,))
    path, dest = f"source.{ext}", f"dest.{ext}"
    rows = {"old": ScriptFacts(bypasses=(bypass("a", "one"), bypass("a", "two")))}
    old = {path: "old"}
    run = lambda new: evaluate(monkeypatch, cfg, lang, old, new, rows)
    assert not run({dest: "old"})
    assert len(run({path: "old", dest: "old"})) == 2
    rows["new"] = ScriptFacts(bypasses=(bypass("a", "one"), bypass("b", "two"), bypass("c", "three")))
    failures = run({path: "new"})
    assert [(f.rule, f.actual) for f in failures] == [(BYPASS, "three")]
    rows["edited"] = ScriptFacts(bypasses=(bypass("a", "one"), bypass("a", "changed")))
    assert not run({path: "edited"})


@pytest.mark.parametrize("lang,path,kind", [("shell", "a.sh", "shellcheck-file"), ("powershell", "a.ps1", "pssa-wide")])
def test_wide_coverage_limits_and_trap_are_independent(monkeypatch, lang, path, kind):
    base = ScriptConfig(function_warn_lines=2, function_fail_lines=4)
    cfg = GoodfenceConfig(languages=(lang,), **{lang: base})
    raw = "pytest || true # reproducer: issue"
    facts = ScriptFacts(
        functions=(FunctionSpan("run", 2, 6), FunctionSpan("main", 7, 9)),
        suppressions=(SuppressionHit(1, kind, "lint"),),
        bypasses=(bypass("run", "pytest || true"), replace(bypass("main", "trap"), rule=TRAP)),
    )
    result = evaluate(monkeypatch, cfg, lang, {}, {path: raw}, {raw: facts})
    assert {f.rule for f in result if f.severity == "HARD FAIL"} == {BYPASS, WIDE, "goodfence-function-size-limit"}
    assert {f.rule for f in result if f.severity == "WARN"} == {TRAP, "goodfence-function-size-warn"}
    allowed = replace(cfg, **{lang: replace(base, allow_suppressions=("lint",))})
    assert WIDE not in [f.rule for f in evaluate(monkeypatch, allowed, lang, {}, {path: raw}, {raw: facts})]
    broken = replace(facts, limit=ParseLimit("nesting", 3))
    errors = evaluate(monkeypatch, cfg, lang, {}, {path: raw}, {raw: broken})
    assert [(f.rule, f.line) for f in errors] == [(PARSE, 3)]


@pytest.mark.parametrize("ci", [True, False])
@pytest.mark.parametrize("change,expected", [("edit", [BYPASS]), ("move", []), ("copy", [BYPASS]), ("limit", [PARSE])])
def test_protected_and_proposed_passes_share_script_history(tmp_path, monkeypatch, ci, change, expected):
    from goodfence import policy
    from goodfence.baseline import BASELINE_REL, format_baseline_toml
    from goodfence.config import CONFIG_REL
    from tests._kit import git_commit_all, git_init_and_commit, git_run

    old = "pytest || true # reproducer: issue\n"
    cfg = format_config(mode="team", target="main", languages=("shell",))
    git_init_and_commit(tmp_path, {
        CONFIG_REL: cfg, BASELINE_REL: format_baseline_toml([], {}, {}), "old.sh": old,
    })
    git_run(tmp_path, "checkout", "-b", "topic")
    new = {"edit": "pytest || :\n", "limit": "broken # reproducer: x\n"}.get(change, old)
    if change != "copy":
        (tmp_path / "old.sh").unlink()
    (tmp_path / "new.sh").write_text(new)
    git_commit_all(tmp_path, "change script")

    def scan(raw, path, config, lookup):
        if raw.startswith(b"broken"):
            return ScriptFacts(limit=ParseLimit("shell-nesting", 1))
        return ScriptFacts(bypasses=(bypass("run", raw.decode().strip()),))

    monkeypatch.setattr(registry.SCRIPT_SCANNERS["shell"], "scan", scan)
    result = policy.evaluate_policy_check(tmp_path, None, target_ref="main", ci_mode=ci)
    assert result.fatal_error is None
    assert [f.rule for f in result.findings] == expected
