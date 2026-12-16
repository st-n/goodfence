"""Immutable inputs shared across independent proposed and protected policy evaluations."""

from __future__ import annotations

import datetime
from dataclasses import replace
from types import MappingProxyType

import pytest

from goodfence import git_io, policy, policy_eval
from goodfence.baseline import BASELINE_REL, WAIVERS_REL, format_baseline_toml
from goodfence.config import CONFIG_REL, GoodfenceConfig, format_config
from goodfence.layers import LayerSnapshot
from goodfence.model import Finding, ScanSnapshot
from tests._kit import git_commit_all, git_init_and_commit, git_run

TODAY = datetime.date(2026, 12, 11)
SKIP = "goodfence-test-skip-added"
TEST_PATH = "tests/test_one.py"
DIRECTIVE = "@pytest.mark.skip(reason='flaky')\n"
BODY = "def test_one():\n    assert True\n"


def _waiver(name, *, rule=SKIP, expiry="2099-01-01"):
    return f'''
[[waiver]]
id = "{name}"
rule = "{rule}"
expires = "{expiry}"
reason = "Fixture"
'''


def _proposal(root, text, *, baseline=True, waivers=None):
    files = {CONFIG_REL: format_config(target="main", mode="team"), TEST_PATH: BODY}
    if baseline:
        files[BASELINE_REL] = format_baseline_toml([], {}, {})
    if waivers:
        files[WAIVERS_REL] = waivers
    target = git_init_and_commit(root, files)
    git_run(root, "checkout", "-b", "topic")
    (root / TEST_PATH).write_text(text)
    return target


def _observe_scans(monkeypatch):
    scans, evaluations = [], []
    scan, evaluate = policy.scan_diff_test_skips, policy.evaluate_snapshot_against_policy

    def observe(added, *, head_sources, base_sources=None):
        assert isinstance(head_sources, MappingProxyType)
        assert base_sources is None or isinstance(base_sources, MappingProxyType)
        result = scan(added, head_sources=head_sources, base_sources=base_sources)
        scans.append(result)
        return result

    def record(*args, **kwargs):
        result = evaluate(*args, **kwargs)
        evaluations.append((kwargs["include_policy_state_findings"], kwargs["raw_diff_skips"], result))
        return result

    monkeypatch.setattr(policy, "scan_diff_test_skips", observe)
    monkeypatch.setattr(policy, "evaluate_snapshot_against_policy", record)
    return scans, evaluations


@pytest.mark.parametrize("ci", [True, False])
@pytest.mark.parametrize("change,expected", [(DIRECTIVE + BODY, [SKIP]), (BODY + "# benign\n", [])])
def test_case_c_scans_once_per_invocation_including_empty_result(tmp_path, monkeypatch, ci, change, expected):
    _proposal(tmp_path, change)
    git_commit_all(tmp_path, "change test")
    scans, evaluations = _observe_scans(monkeypatch)
    for count in (1, 2):
        outcome = policy.evaluate_policy_check(tmp_path, None, target_ref="main", ci_mode=ci, as_of=TODAY)
        assert outcome.fatal_error is None
        assert [f.rule for f in outcome.findings] == expected
        assert len(scans) == count and len(evaluations) == 2 * count
        proposed, protected = evaluations[-2:]
        assert proposed[0] and not protected[0]
        assert proposed[1] is protected[1]
        assert proposed[1].cache_info().hits == 1
        assert proposed[1]() == tuple(scans[-1])
        if count == 2:
            assert proposed[1] is not evaluations[0][1]


@pytest.mark.parametrize("invalid", [False, True])
def test_no_diff_scan_on_missing_or_invalid_baseline(tmp_path, monkeypatch, invalid):
    target = _proposal(tmp_path, DIRECTIVE + BODY, baseline=False)
    if invalid:
        (tmp_path / BASELINE_REL).write_text("broken = [")
    bundle = policy.load_policy_from_worktree(tmp_path)
    assert bundle.baseline_doc is None
    scans, evaluations = _observe_scans(monkeypatch)
    # An invalid protected policy is rejected upstream. Exercise both lazy returns directly in Case C.
    protected = replace(bundle, errors=())
    result = policy._evaluate_against_target(
        repo=tmp_path, cli_langs=None, target_commit=target, tree_P=None,
        pT=protected, pP=bundle, today=TODAY, apply_rename_map=False,
    )
    assert result.fatal_error is None
    assert {f.rule for f in result.findings} == {"goodfence-baseline-invalid"}
    assert [state for state, _, _ in evaluations] == [True, False]
    assert not scans and evaluations[0][1].cache_info().misses == 0


def test_case_c_applies_waivers_and_accounts_for_use_independently(tmp_path, monkeypatch):
    size = "goodfence-file-size-limit"
    cycle = "goodfence-cycle-new"
    stale = _waiver("unused", rule="goodfence-suppression-grown")
    shared = _waiver("size", rule=size)
    base = "schema = 1\n" + stale + shared
    _proposal(tmp_path, DIRECTIVE + BODY, waivers=base + _waiver("target-only", rule=cycle))
    (tmp_path / WAIVERS_REL).write_text(base)
    git_commit_all(tmp_path, "tighten the cycle waiver and change the test")
    scans, evaluations = _observe_scans(monkeypatch)
    size_hit = Finding("HARD FAIL", size, "large.py", 1, "large.py", "small", "large")
    cycle_hit = Finding("HARD FAIL", cycle, "pkg/a.py", 1, "python:pkg::a", "acyclic", "in cycle")
    warning = Finding("WARN", "scan-warning", "warn.py", 1, "", "", "")
    monkeypatch.setattr(policy_eval, "evaluate_file_sizes", lambda *args, **kwargs: [size_hit])
    monkeypatch.setattr(policy_eval, "evaluate_cycles", lambda *args, **kwargs: [cycle_hit])
    monkeypatch.setattr(policy_eval, "evaluate_scan_warnings", lambda snap: [warning])
    applications = []
    apply = policy_eval.apply_waivers_tracked

    def record(raw, active, **kwargs):
        result = apply(raw, active, **kwargs)
        applications.append((raw, result[2]))
        return result

    monkeypatch.setattr(policy_eval, "apply_waivers_tracked", record)
    outcome = policy.evaluate_policy_check(tmp_path, None, target_ref="main", ci_mode=True, as_of=TODAY)
    assert outcome.fatal_error is None
    ((skip,),) = scans
    (closure, used_self), (proposed, used_p), (protected, used_t) = applications
    assert closure == [cycle_hit, size_hit, warning] and used_self == {"size"}
    assert proposed is not protected and proposed == protected == [cycle_hit, size_hit, skip, warning]
    assert proposed[2] is protected[2] is skip
    assert used_p == {"size"} and used_t == {"size", "target-only"}
    (_, _, (left, notes_p, active_p)), (_, _, (right, notes_t, active_t)) = evaluations
    assert [w.id for w in active_p] == ["unused", "size"]
    assert [w.id for w in active_t] == ["unused", "size", "target-only"]
    assert left[:3] == [cycle_hit, skip, warning] and right == [skip, warning]
    unused, = left[3:]
    assert (unused.rule, unused.symbol) == ("goodfence-waiver-unused", "unused")
    assert len(notes_p) == 1 and notes_p == notes_t[1:] and len(notes_t) == 2
    assert "`target-only`" in notes_t[0]
    assert outcome.waived_notes == notes_t
    assert outcome.findings == [cycle_hit, skip, unused, warning]


def test_skip_added_and_bare_cr_waivers_are_rejected_and_non_waivable(tmp_path):
    from goodfence.waivers import NON_WAIVABLE_RULES, Waiver, apply_waivers_tracked, load_and_check_waivers

    assert {SKIP, "goodfence-bare-cr"} <= NON_WAIVABLE_RULES
    waivers_toml = (
        "schema = 1\n"
        + _waiver("w-skip", rule=SKIP)
        + _waiver("w-cr", rule="goodfence-bare-cr")
    )
    active, wf = load_and_check_waivers(waivers_toml, as_of=TODAY)
    assert active == []
    assert [(f.rule, f.symbol, f.actual) for f in wf] == [
        ("goodfence-baseline-invalid", "w-skip", SKIP),
        ("goodfence-baseline-invalid", "w-cr", "goodfence-bare-cr"),
    ]
    raw_findings = [
        Finding("HARD FAIL", SKIP, "t.py", 1, "Python pytest/unittest skip", "active test", "@ pytest . mark . skip"),
        Finding("HARD FAIL", "goodfence-bare-cr", "t.py", 1, "t.py", "LF or CRLF line endings", "bare carriage return"),
    ]
    forced = [
        Waiver("w-skip", SKIP, "bypass", datetime.date(2099, 1, 1)),
        Waiver("w-cr", "goodfence-bare-cr", "bypass", datetime.date(2099, 1, 1)),
    ]
    kept, notes, used = apply_waivers_tracked(raw_findings, forced, as_of=TODAY)
    assert kept == raw_findings and notes == [] and used == set()

    # E2E check --ci refuses waiving @pytest.mark.skip, test.only, or bare CR
    _proposal(tmp_path, DIRECTIVE + BODY, waivers=waivers_toml)
    (tmp_path / "web/a.test.ts").parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / "web/a.test.ts").write_bytes(b'test.only("x", () => {});\n')
    (tmp_path / "tests/test_cr.py").write_bytes(b"x = 1\r# '''\nimport pytest\n@pytest.mark.skip\ndef test_s(): assert 0\n# '''\n")
    git_commit_all(tmp_path, "add skips and bare cr under invalid waivers")
    out = policy.evaluate_policy_check(tmp_path, None, target_ref="main", ci_mode=True, as_of=TODAY)
    assert out.fatal_error is None
    rules = {f.rule for f in out.findings if f.severity == "HARD FAIL"}
    assert {SKIP, "goodfence-bare-cr", "goodfence-baseline-invalid"} <= rules
    assert not out.waived_notes


def test_pep263_coding_cookie_bom_and_bare_cr_skip_smuggling_fail_closed():
    from goodfence.ratchet import scan_diff_test_skips

    def scan_bytes(rel: str, raw: bytes):
        lines = raw.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n").split("\n")
        return scan_diff_test_skips({rel: [(i, "") for i in range(1, max(len(lines), 1) + 1)]}, head_sources={rel: raw})

    # Opus §5 exact reproducer (latin-1 0xAA = U+00AA -> NFKC 'a' -> pytest.mark.skip)
    opus = (
        b"# -*- coding: latin-1 -*-\nimport pytest\n\n\n"
        b"@pytest.m\xaark.skip\ndef test_payment_refund_is_authorized():\n    assert authorize() is True\n"
    )
    hits = scan_bytes("tests/test_refund.py", opus)
    assert [(h.rule, h.line, h.symbol, h.actual) for h in hits] == [
        (SKIP, 5, "Python pytest/unittest skip", "@ pytest . m\u00aark . skip"),
    ]

    # CP1252 0xAA + UTF-8 BOM before `from pytest import skip`
    cp1252 = b"# coding: cp1252\nimport pytest\n@pytest.m\xaark.skip\ndef test_c(): pass\n"
    assert [(h.rule, h.line) for h in scan_bytes("tests/test_cp1252.py", cp1252)] == [(SKIP, 3)]
    bom_from = b"\xef\xbb\xbffrom pytest import skip\nskip('flaky')\n"
    assert [(h.rule, h.line) for h in scan_bytes("tests/test_bom.py", bom_from)] == [(SKIP, 2)]

    # Unsupported non-UTF-8 coding cookies fail closed (raw_unicode_escape, cp437, utf_7)
    for raw in (
        b"# -*- coding: raw_unicode_escape -*-\nimport pytest\n@pytest.mark.\\u0073kip\ndef test_u(): assert False\n",
        b"# -*- coding: cp437 -*-\nimport pytest\n@pytest.m\xa6rk.skip\ndef test_c(): assert False\n",
        b"# -*- coding: utf_7 -*-\nimport pytest\n@pytest.mark.+AHM-kip\ndef test_7(): assert False\n",
    ):
        uhits = scan_bytes("tests/test_exotic.py", raw)
        assert [(h.rule, h.symbol) for h in uhits] == [(SKIP, "Python unsupported coding cookie")], raw

    # Clean positive controls (UTF-8, UTF-8 cookie, clean latin-1, clean cp1252) pass with 0 findings
    for clean in (
        b"def test_ok():\n    assert True\n",
        b"# -*- coding: utf-8 -*-\ndef test_ok():\n    assert 'caf\xc3\xa9'\n",
        b"# -*- coding: latin-1 -*-\ndef test_ok():\n    assert 'caf\xe9'\n",
        b"# -*- coding: cp1252 -*-\ndef test_ok():\n    assert '\x80'\n",
    ):
        assert scan_bytes("tests/test_clean.py", clean) == [], clean

    # Carbon F4(a) bare-CR `# '''` skip smuggling caught alongside bare-CR
    sm = b"x=1\r# '''\nimport pytest\n@pytest.mark.skip\ndef test_s(): assert 0\n# '''\n"
    sm_hits = scan_bytes("tests/test_smuggle.py", sm)
    assert [(h.rule, h.line) for h in sm_hits] == [("goodfence-bare-cr", 1), (SKIP, 3)]


def test_standalone_evaluation_keeps_original_diff_scan(tmp_path, monkeypatch):
    _proposal(tmp_path, DIRECTIVE + BODY)
    bundle = policy.load_policy_from_worktree(tmp_path)
    calls = []
    scan = policy_eval.scan_diff_test_skips

    def observe(*args, **kwargs):
        calls.append(kwargs["head_sources"])
        return scan(*args, **kwargs)

    monkeypatch.setattr(policy_eval, "scan_diff_test_skips", observe)
    sources = {TEST_PATH: DIRECTIVE + BODY}
    result, _, _ = policy.evaluate_snapshot_against_policy(
        ScanSnapshot(), [], {}, {TEST_PATH: [(1, DIRECTIVE)]}, bundle, as_of=TODAY, head_sources=sources,
    )
    assert calls == [sources] and [f.rule for f in result] == [SKIP]


def _count_listings(monkeypatch):
    run = git_io.run_git_bytes
    calls = []

    def counted(root, args, **kwargs):
        if args[:2] == ["ls-tree", "-r"]:
            calls.append(args[-1])
        return run(root, args, **kwargs)

    monkeypatch.setattr(git_io, "run_git_bytes", counted)
    return calls


def test_one_raw_listing_shared_across_alias_snapshot_walk_and_diff(tmp_path, monkeypatch):
    git_init_and_commit(tmp_path, {"src/a.py": "a\n", "lib/b.py": "b\n", "c": "c\n"})
    (tmp_path / "link.py").symlink_to("src/a.py")
    oid = git_commit_all(tmp_path, "link")
    calls = _count_listings(monkeypatch)
    with git_io.git_revision_snapshot():
        assert policy.check_tree_policy_aliases(tmp_path, oid) == ([], None)
        raw, err = git_io.list_tree_entries_raw(tmp_path / "src" / "..", oid)
        assert err is None and isinstance(raw, MappingProxyType)
        with pytest.raises(TypeError):
            raw[b"bad"] = ("100644", "blob", oid)
        assert LayerSnapshot(tmp_path, GoodfenceConfig(), tree_oid=oid).all_repo_paths == {"src/a.py", "lib/b.py", "c"}
        assert git_io.walk_tree_files(tmp_path, oid, frozenset({".py"}), exclude_dirs=("lib",)) == (
            {"src/a.py": "a\n"}, None,
        )
        result, err = policy._load_head_sources_for_diff(
            tmp_path, oid, {"src/a.py": []}, tree_oid=oid,
            diff_entries=[("D", "c", "c"), ("A", "", "link.py"), ("M", "", "lib/b.py")],
        )
        assert err is None and list(result.items()) == [("lib/b.py", b"b\n"), ("src/a.py", b"a\n")]
        assert calls == [oid]
        with git_io.git_revision_snapshot():
            assert git_io.list_tree_entries_raw(tmp_path, oid)[0] is not raw
        assert git_io.list_tree_entries_raw(tmp_path, oid)[0] is raw
    assert git_io.list_tree_entries_raw(tmp_path, oid)[0] is not raw
    assert calls == [oid] * 3


def test_memo_bypasses_mutable_refs_and_is_scoped_to_repo(tmp_path, monkeypatch):
    oid = git_init_and_commit(tmp_path, {"a": "first"})
    calls = _count_listings(monkeypatch)
    with git_io.git_revision_snapshot():
        first, _ = git_io.list_tree_entries_raw(tmp_path, "HEAD")
        (tmp_path / "new").write_text("next")
        git_commit_all(tmp_path, "new head")
        second, _ = git_io.list_tree_entries_raw(tmp_path, "HEAD")
        assert set(second) - set(first) == {b"new"}
        assert git_io.list_tree_entries_raw(tmp_path, oid)[0] == first
        other = tmp_path / "other"
        git_init_and_commit(other, {"a": "different"})
        assert git_io.list_tree_entries_raw(other, oid)[1]
    assert calls == ["HEAD", "HEAD", oid, oid]


@pytest.mark.parametrize("error", [(1, b"", b"failed"), (0, b"bad", b""), (0, b"bad\0", b"")])
def test_memo_retries_errors_and_bounds_successful_entries(tmp_path, monkeypatch, error):
    calls = []

    def read(repo, args):
        calls.append(args[-1])
        return error if len(calls) == 1 else (0, b"", b"")

    monkeypatch.setattr(git_io, "run_git_bytes", read)
    first = "a" * 40
    with git_io.git_revision_snapshot():
        assert git_io.list_tree_entries_raw(tmp_path, first)[1]
        for _ in range(2):
            assert git_io.list_tree_entries_raw(tmp_path, first) == ({}, None)
        assert len(calls) == 2
        for char in "bcdef":
            assert git_io.list_tree_entries_raw(tmp_path, char * 64) == ({}, None)
        assert git_io.list_tree_entries_raw(tmp_path, first) == ({}, None)
        assert len(calls) == 8


def test_listing_hit_does_not_hide_blob_failures(tmp_path, monkeypatch):
    oid = git_init_and_commit(tmp_path, {"app.py": "pass\n"})
    with git_io.git_revision_snapshot():
        assert git_io.list_tree_entries_raw(tmp_path, oid)[1] is None
        monkeypatch.setattr(git_io, "_MAX_SOURCE", 1)
        _, error = policy._load_head_sources_for_diff(tmp_path, oid, {"app.py": []}, tree_oid=oid, diff_entries=[])
        assert "limit" in error
        monkeypatch.setattr(policy, "read_blobs_batch", lambda *args: ({}, None))
        _, error = policy._load_head_sources_for_diff(tmp_path, oid, {"app.py": []}, tree_oid=oid, diff_entries=[])
        assert "missing git blob" in error


@pytest.mark.parametrize(("ext", "source", "line"), [
    ("py", "from unittest import skipIf as hide\n@hide(\n    check(1),\n    'why'\n)\ndef test(): pass", 3),
    ("py", "from pytest import mark as m\nmarker = m.skipif(\n    check(1)\n)", 4),
    ("py", "from unittest import SkipTest as Stop\nraise Stop(\n    'why'\n)", 3),
    ("py", "pytest.skip('earlier')\npytest.skip(\n    'now'\n)", 3),
    ("ts", "it./*comment*/skip('case')", 1),
    ("js", "test.//comment\n only('case')", 2),
])
def test_only_changed_tokens_in_multiline_skip_are_reported(ext, source, line):
    from goodfence.langs.python import scan_python, track_python_tokenization
    from goodfence.ratchet import scan_diff_test_skips

    name = f"module.{ext}"
    with track_python_tokenization():
        if ext == "py":
            scan_python({name: source})
        hits = scan_diff_test_skips({name: [(line, source.splitlines()[line - 1])]}, head_sources={name: source})
        assert [(f.rule, f.line) for f in hits] == [(SKIP, line)]
        after = source.count("\n") + 2
        assert not scan_diff_test_skips({name: [(after, "pass")]}, head_sources={name: source + "\npass"})


def _scan_all_lines(rel: str, src: str):
    from goodfence.ratchet import scan_diff_test_skips

    added = [(i, ln) for i, ln in enumerate(src.splitlines(), start=1)]
    return scan_diff_test_skips({rel: added}, head_sources={rel: src})


def test_python_fullwidth_only_skip_token_and_aliased_import():
    from goodfence.langs.python import scan_python, track_python_tokenization

    # Fullwidth `skip` is the file's ONLY skip token (kills raw-text prefilter in python.py & ratchet.py).
    only_fw = "import pytest\n@pytest.mark.\uff53\uff4b\uff49\uff50\ndef test_fw():\n    pass\n"
    with track_python_tokenization():
        scan_python({"pkg/fw_helper.py": only_fw})
        hits = _scan_all_lines("pkg/fw_helper.py", only_fw)
    assert [h.rule for h in hits] == [SKIP]
    assert [h.rule for h in _scan_all_lines("tests/test_fw.py", only_fw)] == [SKIP]

    # Aliased import under a fullwidth name (kills canon-at-match-site-only mutant).
    for src in (
        "from unittest import skip as \uff48\uff49\uff44\uff45\n@hide\ndef test_a():\n    pass\n",
        "from unittest import \uff53\uff4b\uff49\uff50 as hide\n@\uff48\uff49\uff44\uff45\ndef test_b():\n    pass\n",
        "from \uff50\uff59\uff54\uff45\uff53\uff54 import \uff53\uff4b\uff49\uff50 as \uff48\uff49\uff44\uff45\ndef test_c():\n    hide('flaky')\n",
    ):
        assert [h.rule for h in _scan_all_lines("tests/test_alias.py", src)] == [SKIP], src


@pytest.mark.parametrize("src", [
    "test[`skip`]('flaky', () => {});\n",
    "test['\\x73kip']('flaky', () => {});\n",
    "test['sk'+'ip']('flaky', () => {});\n",
    "this['skip']();\n",
    "this['sk'+'ip']();\n",
    "test.\\u0073kip('flaky', () => {});\n",
    "test.sk\\u{69}p('flaky', () => {});\n",
    "test[flag ? 'skip' : 'run']('flaky', () => {});\n",
])
def test_jsts_computed_member_and_escaped_skips(src):
    hits = _scan_all_lines("tests/sample.test.ts", src)
    assert [h.rule for h in hits] == [SKIP], src


def test_jsts_computed_member_non_skip_controls():
    clean = "test['skip' + 'Helper']('ok', () => {});\ntest[dynamicKey]('ok', () => {});\n"
    assert _scan_all_lines("tests/sample.test.ts", clean) == []


def test_jsts_reproducer_direct_argument_only_not_arrow_body():
    for evasion in (
        "test.skip('flaky', () => 'reproducer: issue-1');\n",
        "xit('flaky', () => 'reproducer: issue-2');\n",
        "this.skip(() => 'reproducer: issue-3');\n",
        "test.skip('flaky', x => 'reproducer: issue-4');\n",
    ):
        assert [h.rule for h in _scan_all_lines("tests/arrow.test.ts", evasion)] == [SKIP], evasion

    for valid in (
        "test.skip('reproducer: issue-1', () => {});\n",
        "test.skip(`reproducer: issue-2`, () => {});\n",
        "xit('reproducer: issue-3', () => {});\n",
        "this.skip('reproducer: issue-4');\n",
    ):
        assert _scan_all_lines("tests/direct.test.ts", valid) == [], valid


@pytest.mark.parametrize(("rel", "src"), [
    ("tests/T.cs", "class T { [@Ignore] void M() {} }\n"),
    ("tests/T.cs", "class T { [\\u0049gnore] void M() {} }\n"),
    ("tests/T.cs", "class T { [\\U00000049gnore] void M() {} }\n"),
    ("tests/T.cs", 'class T { [Fact(@Skip = "flaky")] void M() {} }\n'),
    ("tests/T.cs", 'class T { [Fact(\\u0053kip = "flaky")] void M() {} }\n'),
    ("tests/T.cs", 'class T { void M() { Assert.@Ignore("flaky"); } }\n'),
    ("tests/T.kt", "@`Disabled`\nfun t() {}\n"),
    ("tests/T.swift", "@`Disabled`\nfunc t() {}\n"),
    ("tests/T.swift", "@`Test`(.`disabled`(\"flaky\"))\nfunc t() {}\n"),
    ("tests/t.rs", "#[r#ignore]\nfn t() {}\n"),
    ("tests/t.rs", "#[cfg_attr(unix, r#ignore)]\nfn t() {}\n"),
])
def test_canonical_skip_identifiers_across_languages(rel, src):
    assert [h.rule for h in _scan_all_lines(rel, src)] == [SKIP], (rel, src)


def test_lexers_emit_canonical_escaped_identifiers_as_single_tokens():
    from goodfence.langs._cfamily_lex import lex_cfamily
    from goodfence.langs.rust import lex_rust

    cs_toks = lex_cfamily("[@Ignore] [\\u0049gnore] [@SuppressMessage]", csharp_strings=True, preproc_lines=True)
    assert [(t.kind, t.raw) for t in cs_toks if t.kind == "IDENT"] == [
        ("IDENT", "@Ignore"), ("IDENT", "\\u0049gnore"), ("IDENT", "@SuppressMessage"),
    ]
    kt_toks = lex_cfamily("@`Disabled` @`Suppress`", nested_block_comments=True, kotlin_strings=True)
    assert [(t.kind, t.raw) for t in kt_toks if t.kind == "IDENT"] == [
        ("IDENT", "`Disabled`"), ("IDENT", "`Suppress`"),
    ]
    sw_toks = lex_cfamily("@`Disabled`", nested_block_comments=True, swift_strings=True)
    assert [(t.kind, t.raw) for t in sw_toks if t.kind == "IDENT"] == [("IDENT", "`Disabled`")]
    rs_toks = lex_rust("#[r#allow(dead_code)] #[r#ignore]")
    assert [(t.kind, t.raw) for t in rs_toks if t.kind == "RAW_IDENT"] == [
        ("RAW_IDENT", "r#allow"), ("RAW_IDENT", "r#ignore"),
    ]


@pytest.mark.parametrize("src", [
    "test[`${'skip'}`]('flaky', () => {});\n",
    "this[`${'skip'}`]();\n",
    "test[`${flag ? 'skip' : 'run'}`]('flaky', () => {});\n",
    "test[`${'sk' + 'ip'}`]('flaky', () => {});\n",
    "test[`${`skip`}`]('flaky', () => {});\n",
    "test[`${`${'skip'}`}`]('flaky', () => {});\n",
    "test[flag ? `${'skip'}` : 'run']('flaky', () => {});\n",
])
def test_jsts_template_substitution_computed_keys(src):
    assert [h.rule for h in _scan_all_lines("tests/tmpl.test.ts", src)] == [SKIP], src


def test_jsts_template_substitution_non_skip_controls():
    clean = "test[`${foo}`]('ok', () => {});\ntest[`sk${''}ip`]('ok', () => {});\n"
    assert _scan_all_lines("tests/tmpl.test.ts", clean) == []


def test_python_combining_mark_identifier_canon_and_import_coalescing():
    from goodfence.ratchet import scan_diff_test_skips

    for src in (
        "from unittest import skip as e\u0301\n@\u00e9\ndef test_a():\n    pass\n",
        "from unittest import skip as \u00e9\n@e\u0301\ndef test_b():\n    pass\n",
        "from unittest import TestCase as T\u0301, skip as hide\n@hide\ndef test_c():\n    pass\n",
        "from unittest import skip as e\u03011\n@\u00e91\ndef test_d():\n    pass\n",
        "from pytest import mark as \u1e3f1\n@m\u03011.skip\ndef test_dot():\n    pass\n",
        "from unittest import skip as \u2118a\n@\u2118a\ndef test_xid_start():\n    pass\n",
    ):
        assert [h.rule for h in _scan_all_lines("tests/test_comb.py", src)] == [SKIP], src

    alias_src = "import unittest\ne\u0301 = unittest.skip\n@\u00e9\ndef test_e():\n    pass\n"
    alias_hits = scan_diff_test_skips({"tests/test_comb.py": [(3, "@\u00e9")]}, head_sources={"tests/test_comb.py": alias_src})
    assert [(h.rule, h.line) for h in alias_hits] == [(SKIP, 3)]

    no_skip = "import pytest\n@pytest.mark.skip\u0301\ndef test_ok():\n    pass\n"
    assert _scan_all_lines("tests/test_comb.py", no_skip) == []


@pytest.mark.parametrize("src", [
    "test.skip('\\u{100000000}', () => {});\n",
    "test.skip('\\u{100000000} reproducer: #1', () => {});\n",
    "test['\\u{100000000}']('flaky', () => {});\n",
    "this['\\u{100000000}']();\n",
    "test['\\uZZZZ']('flaky', () => {});\n",
    "test['\\xZZ']('flaky', () => {});\n",
    "test['\\uD800']('flaky', () => {});\n",
    "test[`${'\\u{100000000}'}`]('flaky', () => {});\n",
])
def test_jsts_malformed_escape_never_crashes_and_fails_closed(src):
    assert [h.rule for h in _scan_all_lines("tests/malformed.test.ts", src)] == [SKIP], src


def test_jsts_fold_depth_exhaustion_and_legacy_octal_keys():
    expr = "'p'"
    for _ in range(70):
        expr = f"(''+{expr})"
    deep = f"('s'+('k'+('i'+{expr})))"
    assert [h.rule for h in _scan_all_lines("tests/fold.test.js", f"test[{deep}]('flaky', () => {{}});\n")] == [SKIP]
    assert [h.rule for h in _scan_all_lines("tests/fold.test.js", f"this[{deep}]();\n")] == [SKIP]

    for src in (
        "test['\\163kip']('flaky', () => {});\n",
        "this['\\163kip']();\n",
        "test['\\163' + 'kip']('flaky', () => {});\n",
    ):
        assert [h.rule for h in _scan_all_lines("tests/octal.test.js", src)] == [SKIP], src
    assert _scan_all_lines("tests/octal.test.js", "test['\\101']('ok', () => {});\n") == []


@pytest.mark.parametrize("src", [
    "xit?.('flaky', () => {});\n",
    "fit?.('focused', () => {});\n",
    "xdescribe?.('suite', () => {});\n",
    "xtest?.('case', () => {});\n",
    "fdescribe?.('suite', () => {});\n",
    "x\\u0069t?.('flaky', () => {});\n",
    "f\\u0069t?.('reproducer: issue-1', () => {});\n",
    "xdesc\\u{72}ibe?.('suite', () => {});\n",
    "xit?.('flaky', () => 'reproducer: issue-1');\n",
])
def test_jsts_optional_call_skips_and_escaped_names(src):
    assert [h.rule for h in _scan_all_lines("tests/opt.test.ts", src)] == [SKIP], src


def test_jsts_optional_call_direct_reproducer_exemption():
    assert _scan_all_lines("tests/opt.test.ts", "xit?.('reproducer: issue-1', () => {});\n") == []
    assert _scan_all_lines("tests/opt.test.ts", "obj.xit?.('not a skip', () => {});\n") == []


@pytest.mark.parametrize("enc", ["koi8-r", "cp1251", "iso-8859-15", "euc-jp", "cp437"])
def test_n1_modified_preexisting_unsupported_cookie_fails_closed(tmp_path, enc):
    base = f"# -*- coding: {enc} -*-\nimport pytest\n\n\ndef test_pay():\n    assert 1 + 1 == 2\n"
    cand = f"# -*- coding: {enc} -*-\nimport pytest\n\n\n@pytest.mark.skip\ndef test_pay():\n    assert 1 + 1 == 3\n"
    files = {
        CONFIG_REL: format_config(target="main", mode="team"),
        BASELINE_REL: format_baseline_toml([], {}, {}),
        "tests/test_payments.py": base,
        "tests/other.py": "x = 1\n",
    }
    git_init_and_commit(tmp_path, files)
    git_run(tmp_path, "checkout", "-b", "cand")
    # Untouched pre-existing unsupported-cookie file must NOT trigger when editing another file.
    (tmp_path / "tests/other.py").write_text("x = 2\n", encoding="utf-8")
    git_commit_all(tmp_path, "edit unrelated file")
    clean = policy.evaluate_policy_check(tmp_path, None, target_ref="main", ci_mode=True, as_of=TODAY)
    assert clean.fatal_error is None and clean.findings == []
    # Modifying the pre-existing unsupported-cookie file fails closed (both add and deletion-only).
    (tmp_path / "tests/test_payments.py").write_text(cand, encoding="utf-8")
    git_commit_all(tmp_path, "modify cookie file with skip")
    out = policy.evaluate_policy_check(tmp_path, None, target_ref="main", ci_mode=True, as_of=TODAY)
    assert out.fatal_error is None
    assert [(f.rule, f.file, f.line, f.symbol) for f in out.findings] == [
        (SKIP, "tests/test_payments.py", 5, "Python unsupported coding cookie"),
    ]
    # Deletion-only edit on pre-existing unsupported-cookie file also fails closed.
    del_only = f"# -*- coding: {enc} -*-\nimport pytest\ndef test_pay():\n    assert 1 + 1 == 2\n"
    (tmp_path / "tests/test_payments.py").write_text(del_only, encoding="utf-8")
    git_commit_all(tmp_path, "deletion-only edit on cookie file")
    out_del = policy.evaluate_policy_check(tmp_path, None, target_ref="main", ci_mode=True, as_of=TODAY)
    assert out_del.fatal_error is None
    assert [(f.rule, f.file, f.line, f.symbol) for f in out_del.findings] == [
        (SKIP, "tests/test_payments.py", 1, "Python unsupported coding cookie"),
    ]


@pytest.mark.parametrize("ci", [True, False])
def test_n2_n2b_n3_symmetric_skip_ratchet_and_untouched_negative_control(tmp_path, ci):
    cases = [
        (
            "n2_unwrap",
            'import pytest\nNOTES = """\n@pytest.mark.skip\n"""\ndef test_pay():\n    assert 1 + 1 == 3\n',
            "import pytest\n@pytest.mark.skip\ndef test_pay():\n    assert 1 + 1 == 3\n",
            [(SKIP, 2)],
        ),
        (
            "n2_hybrid_unwrap_plus_add",
            'import pytest\nNOTES = """\n@pytest.mark.skip\n"""\ndef test_pay():\n    assert 1 + 1 == 3\n',
            "import pytest\n@pytest.mark.skip\ndef test_pay():\n    assert 1 + 1 == 3\n# comment\n",
            [(SKIP, 2)],
        ),
        (
            "n2b_reproducer_deleted",
            'import pytest\n@pytest.mark.skip(\n    reason="reproducer: issue-1",\n)\ndef test_pay():\n    assert 0\n',
            "import pytest\n@pytest.mark.skip(\n)\ndef test_pay():\n    assert 0\n",
            [(SKIP, 2)],
        ),
        (
            "n3_move_existing_skip",
            "import pytest\n\n\n@pytest.mark.skip\ndef test_ui():\n    assert True\n\n\ndef test_pay():\n    assert 1 == 1\n",
            "import pytest\n\n\ndef test_ui():\n    assert True\n\n\n@pytest.mark.skip\ndef test_pay():\n    assert 1 == 2\n",
            [(SKIP, 8)],
        ),
        (
            "neg_untouched_preexisting_skip",
            "import pytest\n\n\n\n@pytest.mark.skip\ndef test_old():\n    assert False\n"
            + "".join(f"# pad {i}\n" for i in range(20))
            + "def test_other():\n    assert 1 == 1\n",
            "import pytest\n\n\n\n@pytest.mark.skip\ndef test_old():\n    assert False\n"
            + "".join(f"# pad {i}\n" for i in range(20))
            + "def test_other():\n    assert 2 == 2\n",
            [],
        ),
        (
            "neg_shifted_untouched_skip",
            "import pytest\n@pytest.mark.skip\ndef test_old():\n    assert False\n",
            "# hdr1\n# hdr2\nimport pytest\n@pytest.mark.skip\ndef test_old():\n    assert False\n",
            [],
        ),
    ]
    for name, base_src, cand_src, expected in cases:
        repo = tmp_path / f"{name}_{ci}"
        files = {
            CONFIG_REL: format_config(target="main", mode="team"),
            BASELINE_REL: format_baseline_toml([], {}, {}),
            "tests/test_payments.py": base_src,
        }
        git_init_and_commit(repo, files)
        git_run(repo, "checkout", "-b", "cand")
        (repo / "tests/test_payments.py").write_text(cand_src, encoding="utf-8")
        git_commit_all(repo, name)
        out = policy.evaluate_policy_check(repo, None, target_ref="main", ci_mode=ci, as_of=TODAY)
        assert out.fatal_error is None, name
        assert [(f.rule, f.line) for f in out.findings] == expected, name
