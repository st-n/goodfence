"""Exercise both frozen scanner entry points with populated scanner results."""

from dataclasses import replace
import json
import os
from pathlib import Path
import re
import subprocess
import sys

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


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()


# ---- P2.1: extra-skip pass. Python, native cold/warm/--no-cache/touched and --ci must agree. ----

_SKIP = b"import pytest\n@pytest.mark.skip\ndef test_a(): pass\n"
_EXEMPT = b"import pytest\n@pytest.mark.skip(reason='reproducer: #1')\nclass TestB:\n    def test_old(self): pass\n"
_PY_TOP = b"".join(b"x%d = %d\n" % (i, i) for i in range(20))
_BARE = {"notes.md": b"a\rb\n", "data.json": b'{"a":1}\r{"b":2}\n', "k.wgsl": b"fn a(){}\rfn b(){}\n", "uv.lock": b"version = 1\rx\n"}
_CR_CASES = {  # id: (base, candidate, rule counts, extra)
    "bare-cr-md-json-wgsl-uvlock": ({}, _BARE, {"goodfence-bare-cr": 4}, {}),
    "eol-crlf": ({}, {"a.md": b"l1\r\nl2\r\n", "b.md": b"l1\rl2\r\n"}, {"goodfence-bare-cr": 1}, {"attrs": b"*.md text eol=crlf\n"}),
    "nul-and-invalid-utf8": ({}, {"a.md": b"a\r\x00b\n", "b.md": b"a\r\xffb\n", "c.json": b"\xff\r"}, {}, {"native": {"goodfence-bare-cr": 3}}),
    "symlink": ({}, {"real.md": b"a\rb\n"}, {"goodfence-bare-cr": 1}, {"links": {"link.md": "real.md"}}),
    # Wave 8c N-1: `--ci` reads objects, where a symlink's blob is its target; a bare CR in it is a finding in both engines.
    "symlink-target-bare-cr-ci": ({}, {"real.md": b"fine\n"}, {"goodfence-bare-cr": 1}, {"ci": True, "links": {"notes.txt": "a\rb"}}),
    "above-5000-files": ({}, {"notes.md": b"a\rb\n"}, {"goodfence-bare-cr": 1}, {"bulk": 5001}),
    "skip-outside-scan-scope": ({"third_party/t/test_a.py": b"def test_a(): pass\n"}, {"third_party/t/test_a.py": _SKIP}, {"goodfence-test-skip-added": 1}, {}),
    "skip-outside-scope-ci": ({"third_party/t/test_a.py": b"def test_a(): pass\n"}, {"third_party/t/test_a.py": _SKIP}, {"goodfence-test-skip-added": 1}, {"ci": True}),
    "exemption-moved-active-test": ({"tests/test_a.py": _EXEMPT + b"def test_good(): pass\n"}, {"tests/test_a.py": _EXEMPT + b"    def test_good(self): pass\n"}, {"goodfence-test-skip-added": 1}, {}),
    "exemption-removed-active-test": ({"tests/test_a.py": _EXEMPT + b"def test_good(): pass\n"}, {"tests/test_a.py": _EXEMPT}, {}, {}),
    "exemption-deleted-active-file": ({"tests/test_a.py": b"import pytest\nclass TestB:\n    def test_old(self): pass\n", "tests/test_b.py": b"def test_b():\n    assert 1\n"},
                                      {"tests/test_a.py": _EXEMPT, "tests/test_b.py": None}, {}, {"ci": True}),
    "ci-merged-tree": ({"third_party/t.py": _PY_TOP}, {"third_party/t.py": _PY_TOP + _SKIP}, {"goodfence-test-skip-added": 1},
                       {"ci": True, "tip": {"third_party/t.py": b"# tip\n" + _PY_TOP}}),
}


def _build_cr_repo(tmp_path: Path, base: dict, cand: dict, extra: dict) -> Path:
    from goodfence.baseline import write_init_files
    from goodfence.config import format_config
    repo = tmp_path / "repo"
    repo.mkdir()
    for args in (("init", "-q", "-b", "main"), ("config", "user.email", "t@example.invalid"), ("config", "user.name", "t"), ("config", "core.autocrlf", "false")):
        _git(repo, *args)
    (repo / ".goodfence").mkdir()
    (repo / ".goodfence/config.toml").write_text(format_config(mode="team", target="main"))
    write_init_files(repo, [], {}, {})

    def put(files: dict) -> None:
        for rel, data in files.items():
            path = repo / rel
            if data is None:
                path.unlink()
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    put({"README.md": b"x\n", **base, **({".gitattributes": extra["attrs"]} if "attrs" in extra else {})})
    for i in range(extra.get("bulk", 0)):
        put({f"bulk/{i // 100}/{i}.txt": b"x\n"})
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    _git(repo, "checkout", "-qb", "cand")
    put(cand)
    for name, target in extra.get("links", {}).items():
        os.symlink(target, repo / name)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "cand")
    if "tip" in extra:  # the target moves on, so `--ci` evaluates a prospective merge tree
        _git(repo, "checkout", "-q", "main")
        put(extra["tip"])
        _git(repo, "commit", "-qam", "tip")
        _git(repo, "checkout", "-q", "cand")
    return repo


@pytest.mark.parametrize("case", _CR_CASES)
def test_p21_extra_skip_pass_is_identical_across_engines_and_cache_states(shared_native_cli, tmp_path, case, monkeypatch):
    base, cand, rules, extra = _CR_CASES[case]
    repo = _build_cr_repo(tmp_path, base, cand, extra)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    ci = ["--ci"] if extra.get("ci") else []

    def run(argv, state):
        env = {**os.environ, "GOODFENCE_STATE_DIR": str(tmp_path / state)}
        proc = subprocess.run([*argv, "check", "--root", str(repo), "--target", "main", "--json", *ci], capture_output=True, env=env)
        return proc.returncode, proc.stdout

    native = [str(shared_native_cli)]
    runs = {"cold": run(native, "n"), "warm": run(native, "n")}
    nocache = subprocess.run([*native, "check", "--root", str(repo), "--target", "main", "--json", "--no-cache", *ci], capture_output=True,
                             env={**os.environ, "GOODFENCE_STATE_DIR": str(tmp_path / "n3")})
    runs["no-cache"] = (nocache.returncode, nocache.stdout)
    for path in repo.rglob("*"):
        if path.is_file() and not path.is_symlink() and ".git" not in path.parts:
            os.utime(path, (2_000_000_000, 2_000_000_000))
    runs["touched"] = run(native, "n")
    oracle = run([sys.executable, "-m", "goodfence"], "py")
    for name, got in runs.items():
        assert got == runs["cold"], f"{case}: {name} differs from cold"
    rc, out = runs["cold"]
    # Only native names program files that no rule reads: here WGSL, which "auto" leaves out.
    out, told = re.subn(rb'"notices": \[\n    "\[NOT JUDGED\] [^"\n]*: WGSL \(\d+ files?\)"\n  \]', b'"notices": []', out)
    assert told == int(any(p.suffix == ".wgsl" for p in repo.rglob("*"))), out
    # Python takes a text with one odd byte for a picture and passes its bare CR. Native names it.
    answers = [(oracle, rules), ((rc, out), extra.get("native", rules))]
    assert (oracle == (rc, out)) == ("native" not in extra), f"{case}: python and native, compared"
    for (code, text), expected in answers:
        findings = json.loads(text)["findings"]
        assert {r: sum(f["rule"] == r for f in findings) for r in {f["rule"] for f in findings}} == expected, findings
        assert code == int(bool(expected))
