"""`goodfence impact` Git history: window, framing, caps, epochs and per-class measurement."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import subprocess
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import blake2s
from pathlib import Path
from types import SimpleNamespace

import pytest

from goodfence import impact, policy_diff
from goodfence.baseline import format_empty_variants_toml
from goodfence.config import format_config
from goodfence.layer_config import format_layer_edges
from goodfence.model import LayerKey, LayerRule
from goodfence.ratchet import NON_WAIVABLE_RULES
from tests._kit import cli_main, git_commit_all, git_init_and_commit, git_run

BASE = int(dt.datetime(2026, 6, 1, 12, tzinfo=dt.UTC).timestamp())
A, B, C = ("a.py::f", "b.py::f"), ("c.py::f", "d.py::f"), ("e.py::f", "f.py::f")
RULE = LayerRule("boundary", ("python",), ("app/**",), (), ("secret",), (), True, "Keep the app portable.")
E1, E2, E3 = (LayerKey("boundary", "python", "app/a.py", "external", "secret"),
              LayerKey("boundary", "python", "app/b.py", "unresolved", '["py-import","missing"]'),
              LayerKey("boundary", "python", "app/c.py", "external", "secret"))
ZERO = dict.fromkeys(impact.GIT_KEYS, 0)


def waiver(wid: str, rule: str = "goodfence-suppression-grown", symbol: str = "*", expires: str = "2027-01-01") -> dict:
    return {"id": wid, "rule": rule, "symbol": symbol, "reason": "migration", "expires": expires}


def pol(*, fams=(), cyc=None, sup=None, warn=None, hard=None, waivers=(), variants=(), det="goodfence/2",
        edges=(), baseline=True, signed=False, **cfg) -> dict:
    """Hand-written canonical policy files; `fams` holds `(members)` or `(id, members)` rows."""
    bl = [f'schema = 1\ndetector = "{det}"\n']
    if warn or hard:
        bl.append("[limits]\n" + (f"warn_lines = {warn}\n" if warn else "") + (f"hard_fail_lines = {hard}\n" if hard else ""))
    for fam in fams:
        fid, members = fam if isinstance(fam[0], str) and fam[0].startswith("cf-") else ("cf-" + fam[0][0][0], fam)
        bl.append(f"[[clone_family]]\nid = {json.dumps(fid)}\ntokens = 80\nmembers = {json.dumps(list(members))}\n")
    bl += [f'[cycles."{pkg}"]\nmodules = 9\nin_cycle = {n}\nacyclic = []\n' for pkg, n in (cyc or {}).items()]
    if sup:
        bl.append("[suppressions]\n" + "".join(f'"{k}" = {v}\n' for k, v in sup.items()))
    if edges:
        bl.append(format_layer_edges(edges) + "\n")
    var = format_empty_variants_toml(det).split("\n#", 1)[0].rstrip() + "\n" + "".join(
        f"[[variant]]\ntokens = 80\nmembers = {json.dumps(list(m))}\nreason = \"split\"\nparity = \"t.py\"\n"
        + ('signed = "owner"\n' if signed else "") for m in variants)
    files = {".goodfence/config.toml": format_config(target="main", **cfg), ".goodfence/variants.toml": var,
             ".goodfence/waivers.toml": "schema = 1\n" + "".join(
                 "[[waiver]]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in w.items()) for w in waivers)}
    return files | ({".goodfence/baseline.toml": "\n".join(bl)} if baseline else {})


def build(repo: Path, *snaps, days=None) -> Path:
    """Linear history through fast-import; each snapshot is the full policy state (None means no policy)."""
    repo.mkdir()
    git_run(repo, "init", "-q", "-b", "main")
    stream = bytearray()
    for i, snap in enumerate(snaps):
        ts = BASE + 86400 * (i if days is None else days[i])
        stream += b"commit refs/heads/main\nmark :%d\ncommitter T <t@example.com> %d +0000\ndata 1\nc\n" % (i + 1, ts)
        stream += (b"from :%d\n" % i if i else b"") + b"deleteall\n"
        for rel, val in ({"src/app.py": f"x = {i}\n"} | (snap or {})).items():
            mode, raw = val if isinstance(val, tuple) else ("100644", val)
            raw = raw.encode() if isinstance(raw, str) else raw
            stream += b"M %s inline %s\ndata %d\n%s\n" % (mode.encode(), rel.encode(), len(raw), raw)
    subprocess.run(["git", "-C", str(repo), "fast-import", "--quiet"], input=bytes(stream), check=True)
    return repo


def run(*argv: str, entry=impact.run_impact_cli) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = entry(list(argv))
    return rc, out.getvalue(), err.getvalue()


def report(repo: Path, *args: str) -> dict:
    rc, out, err = run("--root", str(repo), "--git-only", "--json", *args)
    assert rc == 0, err
    doc = json.loads(out)
    return {"cov": doc["coverage"]["git"], "m": doc["measured"]["git"]}


def measured(tmp_path: Path, *snaps, args=(), name="r", **kw) -> tuple[dict, dict]:
    rep = report(build(tmp_path / name, *snaps, **kw), *args)
    return rep["m"], rep["cov"]


def test_root_policy_text_excerpt_json_shape_and_cli_dispatch(tmp_path):
    repo = build(tmp_path / "r", *[pol(fams=[A])] * 15)
    rc, text, err = run("impact", "--root", str(repo), entry=cli_main)
    assert (rc, err) == (0, "")
    assert text.splitlines()[:3] == ["Git · 15 first-parent commits examined · root reached",
                                     "Policy directory present at tip · 0 policy transitions",
                                     "Clone-family allowances retired  0"]
    assert "Local" not in text and "Open expired at tip              0" in text
    rc, out, _ = run("--root", str(repo), "--json")
    doc = json.loads(out)
    assert list(doc) == ["schema", "coverage", "measured"] and doc["schema"] == 1
    assert all(list(doc[k]) == ["git", "local"] and doc[k]["local"] is None for k in ("coverage", "measured"))
    assert doc["measured"]["git"] == ZERO and doc["coverage"]["git"] == {
        "commits_examined": 15, "root_reached": True, "policy_at_tip": True, "policy_transitions": 0,
        "unparseable_snapshots": 0, "truncated_by_commit_cap": False, "truncated_by_tree_cap": False,
        "truncated_by_byte_cap": False, "since": None, "omitted": dict.fromkeys(impact.CLASSES, 0)}
    assert len({run("--root", str(repo), "--json")[1] for _ in range(2)}) == 1


def test_no_initialized_policy_has_coverage_null_measures_and_no_card(tmp_path):
    repo = build(tmp_path / "r", None, pol(baseline=False), None)
    rc, text, _ = run("--root", str(repo), "--git-only")
    assert rc == 0 and "No initialized policy in window" in text and "Clone-family" not in text
    assert report(repo)["m"] is None and report(repo)["cov"]["policy_transitions"] == 2
    assert run("--root", str(repo), "--export-anonymous") == (2, "", impact.CARD_FAIL)


def test_every_class_measured_once_with_card(tmp_path):
    old = pol(fams=[A, ("cf-b", B)], cyc={"python:p": 4, "python:q": 2, "python:gone": 3},
              sup={"python:p": 3, "python:gone": 2}, warn=1000, hard=2000,
              waivers=[waiver("W-1", expires="2026-06-01"), waiver("W-2", "goodfence-cycle-new")])
    new = pol(fams=[("cf-renamed", B)], cyc={"python:p": 0, "python:q": 1}, sup={"python:p": 0}, warn=900, hard=1900,
              waivers=[waiver("W-2", "goodfence-cycle-new")])
    m, cov = measured(tmp_path, old, new, days=[0, 5])
    assert m == ZERO | {"clone_families": 1, "cyclic_module_units": 5, "packages_acyclic": 1, "suppression_units": 3,
                        "warn_limit_tightenings": 1, "hard_limit_tightenings": 1, "waivers_closed": 1,
                        "closed_already_expired": 1}
    assert cov["policy_transitions"] == 1 and cov["omitted"] == dict.fromkeys(impact.CLASSES, 0)
    card = '{"v":1,"git_window_at_least":{"clone_families":1,"packages_acyclic":1,"forbidden_rows":0,"waivers_closed":1}}\n'
    for extra in ((), ("--json",)):
        assert run("--root", str(tmp_path / "r"), "--export-anonymous", *extra) == (0, card, "")


@pytest.mark.parametrize("n,bucket", [(0, 0), (1, 1), (4, 1), (5, 5), (19, 5), (20, 20), (2**31, 20)])
def test_card_buckets_round_down_and_stay_compact(n, bucket):
    doc = {"measured": {"git": dict.fromkeys(impact.GIT_KEYS, n), "local": {"blocked_checks": n, "paired_clears": n}}}
    line = impact.card(doc, False)
    assert line == '{"v":1,"git_window_at_least":' + json.dumps(dict.fromkeys(impact.CARD_KEYS, bucket), separators=(",", ":")) + "}\n"
    assert impact.card(doc, True) == '{"v":1,"user_at_least":{"blocked_checks":%d}}\n' % bucket
    assert len(line.encode()) <= 128 and line.isascii()


@pytest.mark.parametrize("cap,examined,root,flag,transitions", [
    ("2", 2, False, True, 0), ("3", 3, False, True, 1), ("4", 4, True, False, 1), ("5", 4, True, False, 1)])
def test_outside_window_parent_seeds_the_oldest_pair(tmp_path, cap, examined, root, flag, transitions):
    m, cov = measured(tmp_path, pol(fams=[A, B]), pol(fams=[B]), pol(fams=[B]), pol(fams=[B]), args=("--max-commits", cap))
    assert (cov["commits_examined"], cov["root_reached"], cov["truncated_by_commit_cap"]) == (examined, root, flag)
    assert cov["policy_transitions"] == m["clone_families"] == transitions


@pytest.mark.parametrize("since,credit", [(None, 2), ("2026-06-11", 1), ("2026-06-21", 1), ("2026-06-22", 0)])
def test_since_filters_child_dates_despite_skew(tmp_path, since, credit):
    snaps = (pol(fams=[A, B, C]), pol(fams=[B, C]), pol(fams=[C]))
    m, cov = measured(tmp_path, *snaps, days=[0, 20, 5], args=("--since", since) if since else ())
    assert (m["clone_families"], cov["policy_transitions"], cov["commits_examined"]) == (credit, credit, 3)
    assert cov["since"] == since


def _commit(repo: Path, files: dict, msg: str) -> str:
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    return git_commit_all(repo, msg)


def test_merge_compares_first_parent_and_foxtrot_follows_feature(tmp_path):
    repo = tmp_path / "r"
    git_init_and_commit(repo, pol(fams=[A, B]) | {"src/m.py": "0\n"})
    git_run(repo, "switch", "-q", "-c", "feat")
    _commit(repo, pol(fams=[B]), "tighten")
    _commit(repo, {"src/f.py": "1\n"}, "feature work")
    git_run(repo, "switch", "-q", "main")
    _commit(repo, {"src/m.py": "1\n"}, "main work")
    git_run(repo, "merge", "-q", "--no-ff", "-m", "merge feat", "feat")
    rep = report(repo)
    assert (rep["cov"]["commits_examined"], rep["cov"]["policy_transitions"], rep["m"]["clone_families"]) == (3, 1, 1)
    git_run(repo, "reset", "-q", "--hard", "HEAD^1")
    git_run(repo, "switch", "-q", "feat")
    git_run(repo, "merge", "-q", "--no-ff", "-m", "merge main", "main")
    git_run(repo, "switch", "-q", "main")
    git_run(repo, "merge", "-q", "--ff-only", "feat")
    rep = report(repo)
    assert (rep["cov"]["commits_examined"], rep["cov"]["policy_transitions"], rep["m"]["clone_families"]) == (4, 1, 1)


def test_mode_only_change_is_no_transition_and_type_change_breaks_the_epoch(tmp_path):
    old = pol(fams=[A, B])
    exe = old | {".goodfence/baseline.toml": ("100755", old[".goodfence/baseline.toml"])}
    snaps = (old, exe, {".goodfence": "not a directory\n"}, pol(fams=[B]), pol(fams=[]))
    m, cov = measured(tmp_path, *snaps)
    assert (cov["policy_transitions"], cov["commits_examined"], m["clone_families"]) == (3, 5, 1)
    assert cov["policy_at_tip"] is True
    m, cov = measured(tmp_path, old, {".goodfence": "file\n"}, name="x")
    assert (cov["policy_at_tip"], cov["policy_transitions"], m) == (False, 1, ZERO | {"open_expired_at_tip": None})


def test_parse_cache_reuses_trees_and_signatures(tmp_path, monkeypatch):
    calls, fetches = [], []
    load, read = policy_diff.load_policy_from_tree, impact.read_blobs_batch
    monkeypatch.setattr(policy_diff, "load_policy_from_tree", lambda *a, **k: calls.append(a[1]) or load(*a, **k))
    monkeypatch.setattr(impact, "read_blobs_batch", lambda top, oids: fetches.append(oids) or read(top, oids))
    one, two = pol(fams=[A, B]), pol(fams=[B])
    exe = one | {".goodfence/baseline.toml": ("100755", one[".goodfence/baseline.toml"])}
    m, cov = measured(tmp_path, one, two, one, exe, two)
    assert (len(calls), len(fetches), cov["policy_transitions"], m["clone_families"]) == (2, 1, 3, 2)
    assert all("prefetch" not in str(c) for c in calls)


@pytest.mark.parametrize("commits,examined,capped", [(128, 128, False), (129, 127, True)])
def test_tree_cap_stops_before_tree_129(tmp_path, commits, examined, capped):
    snaps = [pol(warn=1000 - i) for i in range(commits)]
    m, cov = measured(tmp_path, *snaps, args=("--max-commits", "1024"))
    assert (cov["commits_examined"], cov["truncated_by_tree_cap"], cov["root_reached"]) == (examined, capped, not capped)
    assert m["warn_limit_tightenings"] == cov["policy_transitions"] == examined - (not capped)


@pytest.mark.parametrize("slack,examined", [(-1, 2), (0, 3)])
def test_byte_cap_truncates_before_first_excess_pair(tmp_path, monkeypatch, slack, examined):
    snaps = [pol(warn=900) | {".goodfence/waivers.toml": "schema = 1\n#" + str(i) * 9987 + "\n"} for i in range(5)]
    shared = sum(len(v) for k, v in snaps[0].items() if not k.endswith("waivers.toml"))
    monkeypatch.setattr(impact, "BYTE_CAP", shared + 4 * 10_000 + slack)
    m, cov = measured(tmp_path, *snaps)
    assert (cov["commits_examined"], cov["truncated_by_byte_cap"], cov["truncated_by_tree_cap"]) == (examined, True, False)
    assert m == ZERO


@pytest.mark.parametrize("size,rc", [(impact.BLOB_CAP, 0), (impact.BLOB_CAP + 1, 2)])
def test_single_policy_blob_cap(tmp_path, size, rc):
    repo = build(tmp_path / "r", pol() | {".goodfence/waivers.toml": "schema = 1\n#" + "x" * (size - 13) + "\n"})
    code, out, err = run("--root", str(repo), "--git-only")
    assert code == rc and (rc == 0 or (out == "" and "1 MiB" in err))


def test_shallow_unborn_non_git_and_missing_objects_exit_2(tmp_path):
    repo = tmp_path / "r"
    git_init_and_commit(repo, pol(fams=[A, B]))
    _commit(repo, pol(fams=[B]), "tighten")
    git_run(tmp_path, "clone", "-q", "--depth", "1", f"file://{repo}", "shallow")
    (tmp_path / "unborn").mkdir()
    git_run(tmp_path / "unborn", "init", "-q")
    (tmp_path / "plain").mkdir()
    for root, needle in (("shallow", "shallow"), ("unborn", "unborn"), ("plain", "")):
        rc, out, err = run("--root", str(tmp_path / root), "--git-only")
        assert (rc, out) == (2, "") and needle in err
    oid = git_run(repo, "rev-parse", "HEAD^:.goodfence/baseline.toml").stdout.strip()
    (repo / ".git/objects" / oid[:2] / oid[2:]).unlink()
    rc, out, err = run("--root", str(repo), "--git-only")
    assert (rc, out) == (2, "") and err.startswith("goodfence impact: ")


def _patch_git(monkeypatch, verb: str, mangle) -> None:
    real = impact.run_git_bytes
    def fake(top, args, **kw):
        rc, out, err = real(top, args, **kw)
        return (rc, mangle(out), err) if args[0] == verb else (rc, out, err)
    monkeypatch.setattr(impact, "run_git_bytes", fake)


@pytest.mark.parametrize("verb,mangle,needle", [
    ("diff-tree", lambda out: out + b"x", "malformed git diff-tree"),
    ("diff-tree", lambda out: b"", "seed mismatch"),
    ("diff-tree", lambda out: out.replace(b"\0.goodfence\0", b"\0.goodfenc\0"), "malformed git diff-tree"),
    ("rev-list", lambda out: out[:-1], "malformed git rev-list"),
    ("rev-list", lambda out: out.replace(b" ", b"  ", 1), "malformed git rev-list"),
    ("rev-list", lambda out: out + out, "malformed git rev-list"),
    ("ls-tree", lambda out: out.replace(b"\t", b" "), "framing"),
])
def test_malformed_git_framing_exits_2(tmp_path, monkeypatch, verb, mangle, needle):
    repo = build(tmp_path / "r", pol(fams=[A, B]), pol(fams=[B]), pol(fams=[B]))
    _patch_git(monkeypatch, verb, mangle)
    rc, out, err = run("--root", str(repo), "--git-only")
    assert (rc, out) == (2, "") and needle in err


def test_diff_record_parser_rejects_bad_groups():
    oid, z = "1" * 40, "0" * 40
    order = {"a" * 40: 0, "b" * 40: 1}
    def rec(old_mode, new_mode, old, new, status):
        return f":{old_mode} {new_mode} {old} {new} {status}\0.goodfence\0".encode()
    head_a, head_b = ("a" * 40 + "\0").encode(), ("b" * 40 + "\0").encode()
    good = head_a + rec("040000", "040000", oid, "2" * 40, "M")
    assert impact._diff_records(good, order, 40) == {"a" * 40: (("040000", oid), ("040000", "2" * 40))}
    pair = head_a + rec("040000", "000000", oid, z, "D") + rec("000000", "100644", z, "3" * 40, "A")
    assert impact._diff_records(pair, order, 40)["a" * 40] == (("040000", oid), ("100644", "3" * 40))
    assert impact._diff_records(head_a + rec("040000", "120000", oid, oid, "T"), order, 40)["a" * 40][1] == ("120000", oid)
    for bad in (head_b + rec("040000", "040000", oid, oid, "M") + good,  # Out of order.
                good + good, head_a + rec("040000", "040000", z, oid, "A"), head_a + rec("000000", "040000", z, oid, "D"),
                head_a + rec("040000", "040000", oid, oid, "M") * 2, head_a, ("c" * 40 + "\0").encode() + good[41:],
                head_a + rec("777777", "040000", oid, oid, "M"), head_a + rec("040000", "100644", oid, oid, "M"),
                head_a + rec("040000", "040000", oid, oid, "T"), head_a + rec("100644", "100755", oid, oid, "T"),
                head_a + rec("100644", "000000", oid, z, "D") + rec("000000", "100755", z, oid, "A")):
        with pytest.raises(impact.ImpactError):
            impact._diff_records(bad, order, 40)


def test_deadline_expiry_exits_2(tmp_path, monkeypatch):
    repo = build(tmp_path / "r", pol(fams=[A, B]), pol(fams=[B]))
    clock = iter(range(0, 10**6, 4))
    monkeypatch.setattr(impact, "time", SimpleNamespace(monotonic=lambda: float(next(clock))))
    rc, out, err = run("--root", str(repo), "--git-only")
    assert (rc, out) == (2, "") and "deadline" in err
    tip, events, real = build(tmp_path / "tip", pol(waivers=[waiver("W-1")])), [], policy_diff.waiver_expiry
    monkeypatch.setattr(policy_diff, "waiver_expiry", lambda row: events.append("expiry") or real(row))
    monkeypatch.setattr(impact, "time", SimpleNamespace(monotonic=lambda: events.append("clock") or 0.0))
    assert run("--root", str(tip), "--git-only")[0] == 0 and events[-2:] == ["expiry", "clock"]  # Checked after the tally.
    clock = iter([0.0] * (events.count("clock") - 1) + [100.0])
    monkeypatch.setattr(impact, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    assert run("--root", str(tip), "--git-only")[:2] == (2, "")


def test_discovery_runs_inside_the_deadline_and_git_output_is_bounded_by_n(tmp_path, monkeypatch):
    from goodfence.agent.launch import _deadline
    repo, seen, limits = build(tmp_path / "r", pol(fams=[A, B]), pol(fams=[B])), [], {}
    real_discover, real_git = impact.discover_git_toplevel, impact.run_git_bytes
    monkeypatch.setattr(impact, "discover_git_toplevel", lambda root: seen.append(_deadline.get()) or real_discover(root))
    monkeypatch.setattr(impact, "run_git_bytes", lambda top, args, **kw: limits.setdefault(args[0], kw["limit"]) and real_git(top, args, **kw))
    assert run("--root", str(repo), "--git-only", "--max-commits", "3")[0] == 0
    assert seen and seen[0] < float("inf") and limits["rev-list"] <= 4 * 64 and limits["diff-tree"] <= 3 * 5 * 64


@pytest.mark.parametrize("root", ["missing", "plain", "r"])
def test_export_failures_print_one_fixed_line(tmp_path, root):
    (tmp_path / "plain").mkdir()
    build(tmp_path / "r", pol(baseline=False))
    assert run("--root", str(tmp_path / root), "--export-anonymous") == (2, "", impact.CARD_FAIL)


def _symlink(files: dict) -> dict:
    return files | {".goodfence/baseline.toml": ("120000", "elsewhere.toml")}


@pytest.mark.parametrize("bad", [
    lambda p: p | {".goodfence/baseline.toml": "schema = [\n"},
    lambda p: p | {".goodfence/baseline.toml": p[".goodfence/baseline.toml"].encode() + b"# \xff\n"},
    _symlink,
    lambda p: p | pol(waivers=[waiver("W-1"), waiver(" W-1 ")]),
    lambda p: p | pol(waivers=[{k: v for k, v in waiver("W-1").items() if k != "expires"}]),
    lambda p: p | pol(waivers=[waiver("W-1", expires="2026-02-30")]),
    lambda p: p | pol(waivers=[waiver("W-1", rule=sorted(NON_WAIVABLE_RULES)[0])]),
])
def test_invalid_snapshot_breaks_the_epoch(tmp_path, bad):
    first = pol(fams=[A, B])
    m, cov = measured(tmp_path, first, bad(first), pol(fams=[B]))
    assert (m["clone_families"], cov["unparseable_snapshots"], cov["policy_transitions"]) == (0, 1, 2)
    m, cov = measured(tmp_path, bad(first), name="tip")
    assert cov["unparseable_snapshots"] == 1 and m is not None and m["open_expired_at_tip"] is None


def test_adoption_removal_and_readoption_break_epochs_and_allow_retiring_again(tmp_path):
    snaps = (pol(baseline=False), pol(fams=[A, B]), None, pol(fams=[B]), pol(fams=[A, B]), pol(fams=[B]))
    m, cov = measured(tmp_path, *snaps)
    assert (m["clone_families"], cov["policy_transitions"]) == (1, 5)


@pytest.mark.parametrize("before,after", [("goodfence/1", "goodfence/2"), ("goodfence/2", "goodfence/1")])
def test_detector_migration_earns_no_clone_credit(tmp_path, before, after):
    m, cov = measured(tmp_path, pol(fams=[A, B], cyc={"python:p": 2}, det=before), pol(cyc={"python:p": 0}, det=after))
    assert (m["clone_families"], m["cyclic_module_units"], cov["omitted"]["clones"]) == (0, 2, 1)


@pytest.mark.parametrize("before,after,credit,omitted", [
    ([A + B], [A, B], 0, 1),  # A split keeps two members in a successor.
    ([("cf-old", A)], [("cf-new", A)], 0, 0),  # A rekey is not a removal.
    ([A, B], [C], 0, 1),  # An unmatched new family makes removals ambiguous.
    ([A, B], [B], 1, 0),
    ([A, B], [(A[0], C[0])], 0, 1),  # One shared member is no predecessor, so the new family is unmatched.
])
def test_clone_splits_rekeys_and_ambiguity(tmp_path, before, after, credit, omitted):
    m, cov = measured(tmp_path, pol(fams=before), pol(fams=after))
    assert (m["clone_families"], cov["omitted"]["clones"]) == (credit, omitted)


@pytest.mark.parametrize("symbol,credit", [
    ("*", 0), ("cf-a", 0), ("cf-a (+2 disjoint)", 0), ("cf-" + blake2s("\n".join(A).encode(), digest_size=4).hexdigest(), 0),
    ("free text", 0), ("cf-0000beef", 1), (None, 1)])
def test_clone_waiver_and_variant_transfers_withhold(tmp_path, symbol, credit):
    after = pol(fams=[B], waivers=[waiver("W-9", "goodfence-clone-new", symbol)] if symbol else [])
    m, cov = measured(tmp_path, pol(fams=[A, B]), after)
    assert (m["clone_families"], cov["omitted"]["clones"]) == (credit, 1 - credit)
    m, cov = measured(tmp_path, pol(fams=[A, B]), pol(fams=[B], variants=[A], signed=True), name="v")
    assert (m["clone_families"], cov["omitted"]["clones"]) == (0, 1)


def impact_family_id(members) -> str:
    return "cf-" + blake2s("\n".join(sorted(members)).encode(), digest_size=4).hexdigest()


@pytest.mark.parametrize("after,credit", [
    (pol(fams=[B], variants=[A]), 1),  # The checker rejects an unsigned variant, so it transfers nothing.
    (pol(fams=[B], waivers=[waiver("W-9", "goodfence-clone-new", expires="2026-06-01")]), 1),  # Expired before the child.
    (pol(fams=[B], waivers=[waiver("W-9", "goodfence-clone-new", expires="2026-06-02")]), 0),  # The expiry day is active.
    (pol(fams=[B], waivers=[waiver("W-9", "goodfence-clone-grown", impact_family_id(A))]), 0),
])
def test_unsigned_variants_and_expired_clone_waivers_do_not_withhold(tmp_path, after, credit):
    m, cov = measured(tmp_path, pol(fams=[(A[1], A[0]), B]), after)  # Baseline members need not be sorted.
    assert (m["clone_families"], cov["omitted"]["clones"]) == (credit, 1 - credit)


def test_member_overlap_index_matches_pairwise_intersection():
    from goodfence.clones import member_overlap
    sets = [frozenset({f"m{i}", f"m{i + 1}", f"m{i + 2}"}) for i in range(0, 3000, 3)]
    shares = member_overlap(sets)
    assert shares(frozenset({"m0", "m2"})) and not shares(frozenset({"m2", "m3"})) and not shares(frozenset())


@pytest.mark.parametrize("added,omitted", [
    ([waiver("W-C", "goodfence-cycle-new", "python:p::m")], {"cycles"}),
    ([waiver("W-C", "goodfence-cycle-new")], {"cycles"}),
    ([waiver("W-S", "goodfence-suppression-grown", "suppressions.python:p")], {"suppressions"}),
    ([waiver("W-S", "goodfence-suppression-grown")], {"suppressions"}),
    ([waiver("W-F", "goodfence-file-size-limit", "src/app.py")], {"size"}),
    ([waiver("W-C", "goodfence-cycle-new", "python:q::m"), waiver("W-S", "goodfence-suppression-grown", "suppressions.x")], set()),
    ([waiver(w, r, expires="2026-06-01") for w, r in (("W-C", "goodfence-cycle-new"), ("W-F", "goodfence-file-size-limit"))], set()),
])
def test_replacement_waivers_withhold_cycles_suppressions_and_size(tmp_path, added, omitted):
    before = pol(cyc={"python:p": 2}, sup={"python:p": 2}, warn=900, hard=1800)
    m, cov = measured(tmp_path, before, pol(cyc={"python:p": 0}, sup={"python:p": 0}, warn=800, hard=1700, waivers=added))
    assert {cls for cls, n in cov["omitted"].items() if n} == omitted
    assert (m["packages_acyclic"], m["suppression_units"], m["warn_limit_tightenings"]) == (
        int("cycles" not in omitted), 2 * ("suppressions" not in omitted), int("size" not in omitted))


def test_disappearing_packages_earn_nothing(tmp_path):
    m, _ = measured(tmp_path, pol(cyc={"python:p": 4}, sup={"python:p": 3}), pol())
    assert m == ZERO


@pytest.mark.parametrize("cfg_before,cfg_after,bl_before,bl_after,credit", [
    (1200, 1200, 1000, 900, 1), (1200, 1100, 1000, 1000, 0), (1200, 1100, None, None, 1), (1200, 1200, 900, 1000, 0),
    (1200, 800, 1000, None, 1), (800, 1200, None, 800, 0)])
def test_effective_thresholds(tmp_path, cfg_before, cfg_after, bl_before, bl_after, credit):
    snaps = (pol(warn=bl_before, hard=bl_before and bl_before * 2, warn_lines=cfg_before, fail_lines=cfg_before * 2),
             pol(warn=bl_after, hard=bl_after and bl_after * 2, warn_lines=cfg_after, fail_lines=cfg_after * 2))
    m, _ = measured(tmp_path, *snaps)
    assert (m["warn_limit_tightenings"], m["hard_limit_tightenings"]) == (credit, credit)


@pytest.mark.parametrize("expires,expired", [("2026-06-11", 0), ("2026-06-10", 1)])
def test_expiry_day_is_active_for_closures_and_tip(tmp_path, expires, expired):
    m, _ = measured(tmp_path, pol(waivers=[waiver("W-1", expires=expires)]), pol(), days=[0, 10])
    assert (m["waivers_closed"], m["closed_already_expired"]) == (1, expired)
    tip = build(tmp_path / "tip", pol(), pol(waivers=[waiver("W-1", expires=expires), waiver("W-2")]), days=[0, 10])
    for args in ((), ("--since", "2026-07-01")):
        assert report(tip, *args)["m"]["open_expired_at_tip"] == expired


@pytest.mark.parametrize("after,credit,omitted", [
    ([waiver("W-2", symbol="pkg")], 0, 1), ([waiver("W-2")], 0, 1), ([waiver("W-1", symbol="pkg", expires="2028-01-01")], 0, 0),
    ([waiver("W-2", "goodfence-cycle-new", symbol="pkg")], 1, 0), ([waiver("W-2", symbol="other")], 1, 0)])
def test_waiver_closures_renewals_and_transfers(tmp_path, after, credit, omitted):
    m, cov = measured(tmp_path, pol(waivers=[waiver("W-1", symbol="pkg")]), pol(waivers=after))
    assert (m["waivers_closed"], cov["omitted"]["waivers"]) == (credit, omitted)


@pytest.mark.parametrize("edges,rules,forbidden,unresolved,omitted", [
    ((), (RULE,), 1, 1, 0),
    ((E3,), (RULE,), 0, 0, 1),  # An addition withholds removals across kinds in its group.
    ((E2,), (replace(RULE, reason="Edited reason."),), 1, 0, 0),  # Enforcement-equivalent rule.
    ((E2,), (replace(RULE, from_globs=("app/**", "app/a.py")),), 1, 0, 0),  # A redundant glob is equivalent too.
    ((E2,), (replace(RULE, to_external=("secret", "vault")),), 0, 0, 0),  # A changed rule earns nothing.
    ((), (), 0, 0, 0),  # A deleted rule earns nothing.
])
def test_layer_rows(tmp_path, edges, rules, forbidden, unresolved, omitted):
    m, cov = measured(tmp_path, pol(edges=(E1, E2), layer_rules=(RULE,)), pol(edges=edges, layer_rules=rules))
    assert (m["forbidden_rows"], m["unresolved_rows"], cov["omitted"]["layers"]) == (forbidden, unresolved, omitted)


def test_layer_waiver_transfer_is_not_a_retirement(tmp_path):
    moved = {"id": "W-L", "rule": "goodfence-layer-forbidden", "symbol": E1.canonical_json(), "reason": "moved",
             "expires": "2027-01-01"}
    rule = replace(RULE, waivable=True)
    m, cov = measured(tmp_path, pol(edges=(E1,), layer_rules=(rule,)), pol(layer_rules=(rule,), waivers=[moved]))
    assert (m["forbidden_rows"], cov["omitted"]["layers"], cov["unparseable_snapshots"]) == (0, 1, 0)


@pytest.mark.parametrize("after_cfg,withheld", [
    (dict(languages=("python",)), set(impact.CLASSES) - {"waivers"}),
    (dict(exclude_dirs=("src",)), set(impact.CLASSES) - {"waivers"}),
    (dict(cycles_gate=("rust",)), {"cycles"})])
def test_scope_narrowing_withholds_affected_classes(tmp_path, after_cfg, withheld):
    full = dict(fams=[A, B], cyc={"python:p": 2}, sup={"python:p": 2}, warn=900, hard=1800, edges=(E1, E2), layer_rules=(RULE,))
    m, cov = measured(tmp_path, pol(**full), pol(fams=[B], cyc={"python:p": 0}, sup={"python:p": 0}, warn=800, hard=1700,
                                                 layer_rules=(RULE,), **after_cfg))
    assert {cls for cls, n in cov["omitted"].items() if n} == withheld
    assert (m["clone_families"] == 0) == ("clones" in withheld) and (m["packages_acyclic"] == 0) == ("cycles" in withheld)


@pytest.mark.parametrize("argv", [
    ["--max-commits", "0"], ["--max-commits", "1025"], ["--max-commits", "+5"], ["--max-commits", "05x"],
    ["--max-commits", "٣"], ["--since", "2026-02-30"], ["--since", "2026-1-01"], ["--since", "20260101"],
    ["--local-only", "--root", "."], ["--local-only", "--max-commits", "3"], ["--git-only", "--local-only"],
    ["--enable-local", "--json"], ["--enable-local", "--disable-local"], ["--disable-local", "--root", "."],
    ["--reset-local", "--since", "2026-01-01"], ["--bogus"], ["stray"], ["--exp"], ["--max", "3"], ["--local", "--json"]])
def test_cli_usage_errors_exit_2_without_stdout(argv):
    rc, out, err = run(*argv)
    assert (rc, out) == (2, "") and err.startswith("goodfence impact: ")


def test_script_hard_failures_are_counted_separately_from_test_skips():
    for rule in ("goodfence-gate-bypass-added", "goodfence-parse-limit",
                 "goodfence-script-suppression-widened", "goodfence-function-size-limit"):
        for file, lang in (("a.sh", "shell"), ("a.bash", "shell"), ("a.PS1", "powershell"), ("a.psm1", "powershell")):
            assert impact.attribute([(rule, file, "HARD FAIL")]) == (rule, lang)
    assert impact.attribute([("goodfence-gate-trap-warn", "a.sh", "WARN")]) is None
