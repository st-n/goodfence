"""Snapshot, target transport and resource controls for advisory compression."""

import sys

import pytest

from goodfence import compression, git_io
from goodfence.compression import evaluate_compression, measure
from goodfence.langs.registry import scan_files
from goodfence.model import ScanSnapshot
from goodfence.policy_rename import collect_layer_rename_pairs
from tests._kit import git_commit_all, git_init_and_commit, git_run


A = "x = 1\n"
D = "x=1;y=2;z=3\n"
RULE = "goodfence-file-compression"
UNAVAILABLE = "goodfence-compression-unavailable"


def evaluate(repo, snap, target, diff, *, tree=None, pairs=(), warn=75, fail=100):
    findings = evaluate_compression(
        repo, snap, target_oid=target, tree_oid=tree, diff_entries=diff, rename_pairs=pairs,
        warn_lines=warn, fail_lines=fail,
    )
    assert all(f.severity == "WARN" and f.line == 1 and f.anchor == f.file for f in findings)
    assert len(findings) == len({f.file for f in findings})
    return findings


def snapshot(files, lang="python"):
    counts = {p: src.count("\n") + int(bool(src) and not src.endswith("\n")) for p, src in files.items()}
    return ScanSnapshot(files_by_lang={lang: files}, file_line_counts=counts)


def test_projection_refill_and_dual_policy(tmp_path):
    path = "tests/app.py"
    base = 80 * A
    target = git_init_and_commit(tmp_path, {path: base})
    (tmp_path / path).write_text(base + D * 10)
    tree = git_commit_all(tmp_path, "packed growth")
    diff, error = git_io.git_diff_name_status_z(tmp_path, target, tree)
    assert not error and diff == [("M", path, path)]
    snap = scan_files({path: base + D * 10})
    (tmp_path / path).write_text("moved = True\n")
    git_commit_all(tmp_path, "advance unrelated live tip")
    args = tmp_path, snap, target, diff
    assert not evaluate(*args, tree=tree, warn=75, fail=150)
    early, = evaluate(*args, tree=tree, warn=100, fail=150)
    assert early.actual == "warn_lines reasons=pack,proj,q,refill,semi"
    hard, = evaluate(*args, tree=tree, warn=95, fail=100)
    assert hard.rule == RULE and hard.file == path
    assert hard.expected == "fail_lines=100 warn_lines=95"
    assert hard.actual == "fail_lines reasons=pack,proj,q,refill,semi"
    assert "old L=80 T=240 Q=80 E=0 P=0 C=0" in hard.detail
    assert "new L=90 T=350 Q=110 E=20 P=20 C=0" in hard.detail
    assert "L_hat=117" in hard.detail
    assert "81 (excess=2 tokens=11), 82 (excess=2 tokens=11), 83 (excess=2 tokens=11)" in hard.detail
    assert not evaluate(*args, tree=tree, warn=89, fail=150)
    assert not evaluate(*args, tree=tree, warn=80, fail=89)
    assert evaluate(*args, tree=tree, warn=100, fail=150) == [early]


def test_old_above_warning_limit_suppresses_early_only(tmp_path):
    target = git_init_and_commit(tmp_path, {"app.py": A * 101})
    snap = snapshot({"app.py": 85 * A + 10 * D})
    args = tmp_path, snap, target, [("M", "app.py", "app.py")]
    assert not evaluate(*args, warn=100, fail=150)
    assert evaluate(*args, warn=90, fail=100)[0].rule == RULE


def test_staged_worktree_untracked_deletions_and_size_eligibility(tmp_path):
    files = {"staged.py": 80 * A, "worktree.py": 80 * A, "deleted.py": 80 * A, "same.py": 80 * A}
    target = git_init_and_commit(tmp_path, files)
    (tmp_path / "staged.py").write_text(80 * A + 10 * D)
    git_run(tmp_path, "add", "staged.py")
    (tmp_path / "worktree.py").write_text(80 * A + 10 * D)
    (tmp_path / "deleted.py").unlink()
    (tmp_path / "added.py").write_text(40 * D)
    diff, error = git_io.git_diff_name_status_z(tmp_path, target)
    assert not error
    snap = scan_files({p.name: p.read_text() for p in tmp_path.glob("*.py")})
    # Neither absent size counts nor unsupported languages should cause target reads or findings.
    snap.files_by_lang["python"]["layer.py"] = "invalid ("
    snap.files_by_lang["rust"] = {"Cargo.toml": "((("}
    snap.files_by_lang["cpp"] = {"x.inl": 99 * D}
    snap.files_by_lang["csharp"] = {"big.cs": 99 * D}
    for path in ("layer.py", "Cargo.toml", "x.inl", "big.cs", "deleted.py", "over.py"):
        diff.append(("A", path, path) if path != "deleted.py" else ("D", path, path))
        if path != "layer.py":
            snap.file_line_counts[path] = 1
    snap.files_by_lang["python"].update({"same.py": "(", "deleted.py": "(", "over.py": "(\n" * 101})
    snap.file_line_counts["over.py"] = 101
    findings = evaluate(tmp_path, snap, target, diff)
    assert [(f.file, f.rule) for f in findings] == [(p, RULE) for p in ("added.py", "staged.py", "worktree.py")]
    assert findings[0].actual == "fail_lines reasons=q"
    assert "old none" in findings[0].detail


def test_proven_rename_transport(tmp_path):
    old, new = "old.py", "new.py"
    base = 86 * A
    target = git_init_and_commit(tmp_path, {old: base})
    git_run(tmp_path, "mv", old, new)
    (tmp_path / new).write_text(base + 4 * D)
    tree = git_commit_all(tmp_path, "rename and grow")
    diff, error = git_io.git_diff_name_status_z(tmp_path, target, tree)
    assert not error and diff[0][0].startswith("R")
    pairs, error = collect_layer_rename_pairs(tmp_path, target, tree)
    assert not error and pairs == {old: new}
    snap = snapshot({new: base + 4 * D})
    warning, = evaluate(tmp_path, snap, target, diff, pairs=pairs, tree=tree)
    assert warning.file == new and "pack" in warning.actual
    assert not evaluate(tmp_path, snap, target, diff, tree=tree)
    for status in ("R089", "C100", "A"):
        assert not evaluate(tmp_path, snap, target, [(status, old, new)], pairs=pairs)
    assert not evaluate(tmp_path, snap, target, diff + [("C100", old, "copy.py")], pairs=pairs)
    assert not evaluate(tmp_path, snap, target, diff, pairs={old: new, "also.py": new})


@pytest.mark.parametrize("lang,origin,path", [
    ("cpp", "x.c", "x.C"), ("jsts", "x.ts", "x.tsx"), ("jsts", "x.jsx", "x.tsx"),
    ("python", "x.txt", "x.py"), ("rust", "Cargo.toml", "x.rs"),
])
def test_dialect_and_new_eligibility_are_absolute(tmp_path, monkeypatch, lang, origin, path):
    monkeypatch.setattr(git_io, "list_tree_entries", lambda *_: pytest.fail("unexpected target read"))
    snap = snapshot({path: D * 40}, lang)
    f, = evaluate(tmp_path, snap, "target", [("R100", origin, path)], pairs={origin: path})
    assert f.rule == RULE and "old none" in f.detail


def test_mode_and_type_changes(tmp_path):
    git_init_and_commit(tmp_path, {"mode.py": A * 80})
    (tmp_path / "link.py").symlink_to("mode.py")
    target = git_commit_all(tmp_path, "target symlink")
    snap = snapshot({"mode.py": A * 80 + D * 4, "link.py": D * 40})
    one, two = evaluate(tmp_path, snap, target, [("T", "link.py", "link.py"), ("M", "mode.py", "mode.py")])
    assert one.rule == two.rule == RULE
    assert "old none" in one.detail and "old L=80" in two.detail


def test_history_missing_explicit_absolute_only(tmp_path):
    snap = snapshot({"a.py": A, "b.py": 50 * D})
    quiet, fired = evaluate(tmp_path, snap, None, None)
    assert quiet.rule == UNAVAILABLE and "absolute-only" in quiet.actual
    assert fired.rule == RULE and "absolute-only" in fired.detail


def test_missing_required_blob_never_empty(tmp_path, monkeypatch):
    target = git_init_and_commit(tmp_path, {"a.py": 80 * A})
    paths = ["a.py", "missing.py"]
    snap = snapshot({p: 40 * D for p in paths})
    diff = [("M", p, p) for p in paths]
    for reply in (({}, None), ({}, "target read failed")):
        monkeypatch.setattr(git_io, "read_blobs_batch", lambda *_: reply)
        failures = evaluate(tmp_path, snap, target, diff)
        assert [f.file for f in failures] == paths
        assert all(f.rule == UNAVAILABLE and "target" in f.actual for f in failures)


def test_target_batch_budget_and_shared_oid(tmp_path, monkeypatch):
    base = 80 * A
    files = {"a.py": base, "b.py": base, "c.py": base + "#\n", "unchanged.py": base + D}
    target = git_init_and_commit(tmp_path, files)
    snap = snapshot({path: 80 * A + D * 4 for path in files})
    diff = [("M", p, p) for p in ("a.py", "b.py", "c.py")]
    batches = []
    read = git_io.read_blobs_batch

    def track(repo, oids):
        batches.append(oids)
        return read(repo, oids)

    assert compression._MAX_TARGET == 128 * 1024**2
    monkeypatch.setattr(compression, "_MAX_TARGET", len(base))
    monkeypatch.setattr(git_io, "read_blobs_batch", track)
    first, second, third = evaluate(tmp_path, snap, target, diff)
    assert len(batches) == len(batches[0]) == 1
    assert first.rule == second.rule == RULE
    assert third.rule == UNAVAILABLE and "batch byte limit" in third.actual


def test_tree_decoding_and_old_failure(tmp_path):
    git_init_and_commit(tmp_path, {"bad.py": "x=(\n"})
    (tmp_path / "ok.py").write_bytes(b"#\xff\r" + A.encode() * 80)
    target = git_commit_all(tmp_path, "raw target")
    snap = snapshot({"bad.py": A, "ok.py": A * 80 + D * 4})
    bad, ok = evaluate(tmp_path, snap, target, [("M", p, p) for p in snap.file_line_counts])
    assert bad.rule == UNAVAILABLE
    assert ok.rule == RULE and "old L=80 T=240" in ok.detail


def test_per_file_lexical_and_budget_failures(tmp_path, monkeypatch):
    assert compression._MAX_BYTES == 16 * 1024**2 and compression._MAX_TOKENS == 2_000_000
    monkeypatch.setattr(compression, "_MAX_BYTES", 16)
    monkeypatch.setattr(compression, "_MAX_TOKENS", 4)
    snap = snapshot({"syntax.py": "if :\n", "tokens.py": 'f"{x+y+z}"', "bytes.py": "界" * 6,
                     "pass.py": "界" * 5 + "\n", "exact.py": 'f"{x+y}"', "broken.py": "("})
    findings = evaluate(tmp_path, snap, "target", [("A", p, p) for p in snap.file_line_counts])
    assert [f.file for f in findings] == ["broken.py", "bytes.py", "syntax.py", "tokens.py"]
    assert all(f.rule == UNAVAILABLE for f in findings)
    assert "byte limit" in findings[1].actual and "token limit" in findings[-1].actual


@pytest.mark.parametrize("lang,path,left,right", [
    ("cpp", "test.c", "(", ")"), ("python", "test.py", "(", ")"),
    ("jsts", "test.ts", "`${", "}`"), ("rust", "test.rs", "[", "]"),
])
def test_nesting_budget(tmp_path, lang, path, left, right):
    assert measure(lang, path, left * 128 + "x" + right * 128).T
    snap = snapshot({path: left * 129 + "x" + right * 129}, lang)
    f, = evaluate(tmp_path, snap, "target", [("A", path, path)])
    assert f.rule == UNAVAILABLE and "nesting" in f.actual


def test_retokenized_span_budget(tmp_path):
    if sys.version_info < (3, 12):
        return  # Earlier grammar forbids quote reuse.
    src = "x" * 6000
    for _ in range(8):
        src = 'f"{' + src + '}"'
    assert measure("python", "x.py", src).T == 9
    snap = snapshot({"x.py": 'f"{' + src + '}"'})
    f, = evaluate(tmp_path, snap, "target", [("A", "x.py", "x.py")])
    assert f.rule == UNAVAILABLE and "expression byte" in f.actual


@pytest.mark.parametrize("lang,path,source", [
    ("cpp", "a.cpp", "/* unclosed"),
    ("rust", "a.rs", 'let a = br##"unfinished"#'),
    ("jsts", "a.ts", "const x = 'abc"),
])
def test_recovered_lexer_truncation_is_unavailable(tmp_path, lang, path, source):
    snap = snapshot({path: source}, lang)
    f, = evaluate(tmp_path, snap, "target", [("A", path, path)])
    assert f.rule == UNAVAILABLE and "unterminated" in f.actual


def test_target_read_error_isolated_from_additions(tmp_path, monkeypatch):
    def fail(*_):
        raise OSError("failed target listing")

    monkeypatch.setattr(git_io, "list_tree_entries", fail)
    snap = snapshot({"a.py": A, "b.py": D * 40})
    diff = [("M", "a.py", "a.py"), ("A", "b.py", "b.py")]
    failed, absolute = evaluate(tmp_path, snap, "target", iter(diff))
    assert failed.rule == UNAVAILABLE and absolute.rule == RULE


def test_target_file_budget_before_fetch(tmp_path, monkeypatch):
    target = git_init_and_commit(tmp_path, {"a.py": A * 5})
    monkeypatch.setattr(compression, "_MAX_BYTES", len(A) * 5 - 1)
    monkeypatch.setattr(git_io, "read_blobs_batch", lambda *_: pytest.fail("oversize blob fetched"))
    f, = evaluate(tmp_path, snapshot({"a.py": A}), target, [("M", "a.py", "a.py")])
    assert f.rule == UNAVAILABLE and "target file byte" in f.actual
