"""Git-backed tests for lease sessions, custody boundaries, comparisons, and quiescence (S1)."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import pytest

from goodfence.git_records import Comparison
from goodfence import lease_git
from goodfence.lease import LeaseInputError
from goodfence.lease_git import (
    LeaseSession, _decode_for_each_ref, _run_git_batch, check_lease, open_lease_session,
)
from tests._kit import git_commit_all, git_init_and_commit, git_run


@pytest.fixture(autouse=True)
def _time_for_slow_machines(monkeypatch: pytest.MonkeyPatch) -> None:
    """A busy test machine needs more than the two seconds of the product. Tests of the limit set their own."""
    monkeypatch.setattr(lease_git, "LEASE_DEADLINE_SECONDS", 60.0)


def _priv_dir(base: Path, name: str = "ext") -> Path:
    d = base / name
    d.mkdir(mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def _make_lease(
    directory: Path, base: str, allow: list[str], *, deny: list[str] | None = None,
    max_files: int | None = None, forbid_new: bool = False, name: str = "lease.toml",
) -> Path:
    lines = ["schema = 1", f'base = "{base}"', f"allow_globs = {allow!r}"]
    if deny is not None:
        lines.append(f"deny_globs = {deny!r}")
    if max_files is not None:
        lines.append(f"max_touched_files = {max_files}")
    if forbid_new:
        lines.append("forbid_new_files = true")
    p = directory / name
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(p, 0o600)
    return p


def _eval(repo: Path, lease_path: Path, **kw):
    with open_lease_session(str(repo), str(lease_path)) as session:
        return check_lease(session, **kw)


def test_l12_l14_l67_l71_containment_and_worktree_verification(tmp_path: Path) -> None:
    """L12-L14, L67, L71: Reject leases/outputs inside repo, .git, linked admin, or sibling worktree; corrupt worktree."""
    repo = tmp_path / "repo"
    head = git_init_and_commit(repo, {"src/a.py": "x = 1\n", "docs/readme.md": "hi\n"})
    ext = _priv_dir(tmp_path)
    wt = tmp_path / "wt_sibling"
    git_run(repo, "worktree", "add", "-b", "wt-branch", str(wt))

    # Valid external lease works from both primary and linked worktree
    ext_lease = _make_lease(ext, head, ["src/**"])
    assert _eval(repo, ext_lease).issues == ()
    assert _eval(wt, ext_lease).issues == ()

    # L12: lease inside checkout
    in_co = _make_lease(repo, head, ["src/**"], name="in_co.toml")
    res_co = _eval(repo, in_co)
    assert [i.actual for i in res_co.issues] == ["in-repository"]
    in_co.unlink()

    # L13: lease inside .git common dir and inside linked admin dir
    in_git = _make_lease(repo / ".git", head, ["src/**"], name="in_git.toml")
    assert [i.actual for i in _eval(repo, in_git).issues] == ["in-repository"]
    assert [i.actual for i in _eval(wt, in_git).issues] == ["in-repository"]
    in_git.unlink()

    wt_admin = repo / ".git" / "worktrees" / "wt_sibling"
    in_admin = _make_lease(wt_admin, head, ["src/**"], name="in_admin.toml")
    assert [i.actual for i in _eval(repo, in_admin).issues] == ["in-repository"]
    assert [i.actual for i in _eval(wt, in_admin).issues] == ["in-repository"]
    in_admin.unlink()

    # L14: lease inside sibling registered linked worktree (and primary from sibling)
    in_sib = _make_lease(wt, head, ["src/**"], name="in_sib.toml")
    assert [i.actual for i in _eval(repo, in_sib).issues] == ["in-repository"]
    in_sib.unlink()

    # L71: output inside current checkout or sibling worktree fails custody
    with pytest.raises(LeaseInputError) as out_cur:
        open_lease_session(str(repo), str(ext_lease), output_path=str(repo / "rep.json"))
    assert out_cur.value.reason == "in-repository"
    with pytest.raises(LeaseInputError) as out_sib:
        open_lease_session(str(repo), str(ext_lease), output_path=str(wt / "rep.json"))
    assert out_sib.value.reason == "in-repository"

    # L67: corrupt back-pointer in registered worktree invalidates both primary and worktree
    gitdir_file = wt_admin / "gitdir"
    orig_ptr = gitdir_file.read_text(encoding="utf-8")
    try:
        gitdir_file.write_text(str(tmp_path / "missing_wt" / ".git") + "\n", encoding="utf-8")
        assert [i.actual for i in _eval(repo, ext_lease).issues] == ["unsafe-administration"]
        assert [i.actual for i in _eval(wt, ext_lease).issues] == ["unsafe-administration"]
    finally:
        gitdir_file.write_text(orig_ptr, encoding="utf-8")


def test_l21_l25_l28_l35_l44_l46_l57_l81_worktree_comparisons(tmp_path: Path) -> None:
    """L21-L25, L28-L35, L44-L46, L57, L81: Tracked, deleted, rename, new files, ignored, policy, binary, subdir root."""
    repo = tmp_path / "repo"
    head = git_init_and_commit(repo, {
        ".gitignore": "*.ign\ntracked.ign\n",
        ".goodfence/config.toml": "schema = 1\n",
        "src/a.py": "line1\nline2\nline3\nline4\n",
        "src/keep.py": "stay = 1\n",
        "src/del.py": "gone = 1\n",
        "src/bin.dat": "binary",
        "docs/other.md": "hello\n",
    })
    (repo / "tracked.ign").write_text("already tracked\n", encoding="utf-8")
    git_run(repo, "add", "-f", "tracked.ign")
    head = git_commit_all(repo, "force track ignored")
    ext = _priv_dir(tmp_path)

    # Touching an untouched file must NOT trigger a false positive or rewrite .git/index
    idx_before = os.stat(repo / ".git" / "index").st_ino
    os.utime(repo / "docs" / "other.md", (time.time() + 10, time.time() + 10))
    lease_src = _make_lease(ext, head, ["src/**"])
    assert _eval(repo, lease_src).issues == ()
    assert os.stat(repo / ".git" / "index").st_ino == idx_before

    # L57: works on repo without .goodfence/ too (tested below); L81: --root below top covers whole repo
    (repo / "docs" / "other.md").write_text("changed\n", encoding="utf-8")
    res_sub = _eval(repo / "src", lease_src)
    assert [(i.rule, i.file) for i in res_sub.issues] == [("goodfence-lease-out-of-scope", "docs/other.md")]
    (repo / "docs" / "other.md").write_text("hello\n", encoding="utf-8")

    # L21-L22, L31-L35: allowed edit + delete + binary + ignored untracked excluded + tracked-ignored & policy included
    (repo / "src" / "a.py").write_text("line1\nline2\nline3\nline4\nedited\n", encoding="utf-8")
    (repo / "src" / "del.py").unlink()
    (repo / "src" / "bin.dat").write_bytes(b"\x00\x01\x02\xff")
    (repo / "ignored_new.ign").write_text("ignored\n", encoding="utf-8")
    (repo / "tracked.ign").write_text("modified tracked ignored\n", encoding="utf-8")
    (repo / ".goodfence" / "config.toml").write_text("schema = 1\n# edited\n", encoding="utf-8")
    (repo / "src" / "untracked.py").write_text("new\n", encoding="utf-8")
    res = _eval(repo, lease_src)
    assert [(i.rule, i.file) for i in res.issues] == [
        ("goodfence-lease-out-of-scope", ".goodfence/config.toml"),
        ("goodfence-lease-out-of-scope", "tracked.ign"),
    ]
    assert res.touched_files == 6  # a.py, del.py, bin.dat, untracked.py, tracked.ign, .goodfence/config.toml (NOT ignored_new.ign)

    # Clean up for rename & new-file tests
    git_run(repo, "checkout", "--", ".")
    (repo / "ignored_new.ign").unlink()
    (repo / "src" / "untracked.py").unlink()

    # L23-L25: Rename checks BOTH old and new endpoints
    git_run(repo, "mv", "src/a.py", "docs/moved.py")
    res_ren_out = _eval(repo, lease_src)
    assert [(i.rule, i.file) for i in res_ren_out.issues] == [("goodfence-lease-out-of-scope", "docs/moved.py")]
    assert res_ren_out.touched_files == 2
    lease_docs = _make_lease(ext, head, ["docs/**"], name="docs.toml")
    res_ren_in = _eval(repo, lease_docs)
    assert [(i.rule, i.file) for i in res_ren_in.issues] == [("goodfence-lease-out-of-scope", "src/a.py")]
    git_run(repo, "reset", "--hard", head)

    # L28-L30, L45, L79, L80: forbid_new_files membership (new file, recreated leaf, symlink replacing file, file replacing dir)
    (repo / "src" / "sub").mkdir()
    (repo / "src" / "sub" / "inside.py").write_text("v = 1\n", encoding="utf-8")
    head2 = git_commit_all(repo, "add sub")
    lease_no_new = _make_lease(ext, head2, ["src/**"], forbid_new=True, name="no_new.toml")

    # Recreate existing base leaf (L29) + symlink replacing regular leaf (L79) -> NOT new!
    (repo / "src" / "keep.py").unlink()
    (repo / "src" / "keep.py").symlink_to("a.py")
    (repo / "src" / "brand_new.py").write_text("hi\n", encoding="utf-8")
    # L80: replace directory src/sub with regular file src/sub
    (repo / "src" / "sub" / "inside.py").unlink()
    (repo / "src" / "sub").rmdir()
    (repo / "src" / "sub").write_text("now a file\n", encoding="utf-8")
    res_nf = _eval(repo, lease_no_new)
    assert [(i.rule, i.file) for i in res_nf.issues] == [
        ("goodfence-lease-new-file-forbidden", "src/brand_new.py"),
        ("goodfence-lease-new-file-forbidden", "src/sub"),
    ]


def test_l73_l78_staged_masks_index_states_nested_repo_and_gitlink(tmp_path: Path) -> None:
    """L73-L78: Staged masked edits/adds, assume-unchanged, skip-worktree, unmerged, nested repo, gitlink ignore-all."""
    repo = tmp_path / "repo"
    head = git_init_and_commit(repo, {"src/ok.py": "ok\n", "secret/a.py": "orig\n"})
    ext = _priv_dir(tmp_path)
    lease = _make_lease(ext, head, ["src/**"], forbid_new=True)

    # L73: Denied staged modification restored in WT
    (repo / "secret" / "a.py").write_text("staged-change\n", encoding="utf-8")
    git_run(repo, "add", "secret/a.py")
    (repo / "secret" / "a.py").write_text("orig\n", encoding="utf-8")
    res73 = _eval(repo, lease)
    assert [(i.rule, i.file) for i in res73.issues] == [("goodfence-lease-out-of-scope", "secret/a.py")]
    git_run(repo, "reset", "--hard", head)

    # L74: Denied staged addition removed in WT -> BOTH scope and new-file findings
    (repo / "secret" / "new.py").write_text("added\n", encoding="utf-8")
    git_run(repo, "add", "secret/new.py")
    (repo / "secret" / "new.py").unlink()
    res74 = _eval(repo, lease)
    assert [(i.rule, i.file) for i in res74.issues] == [
        ("goodfence-lease-out-of-scope", "secret/new.py"),
        ("goodfence-lease-new-file-forbidden", "secret/new.py"),
    ]
    git_run(repo, "reset", "--hard", head)

    # L75: assume-unchanged and skip-worktree -> unsupported-index
    git_run(repo, "update-index", "--assume-unchanged", "src/ok.py")
    assert [i.actual for i in _eval(repo, lease).issues] == ["unsupported-index"]
    git_run(repo, "update-index", "--no-assume-unchanged", "src/ok.py")

    git_run(repo, "update-index", "--skip-worktree", "src/ok.py")
    assert [i.actual for i in _eval(repo, lease).issues] == ["unsupported-index"]
    git_run(repo, "update-index", "--no-skip-worktree", "src/ok.py")

    # L77: Nested untracked repository -> incomplete-comparison
    nested = repo / "nested"
    git_init_and_commit(nested, {"x.py": "1\n"})
    assert [i.actual for i in _eval(repo, lease).issues] == ["incomplete-comparison"]
    shutil.rmtree(nested)

    # L76: Unmerged index -> unsupported-index
    git_run(repo, "checkout", "-b", "side")
    (repo / "src" / "ok.py").write_text("side\n", encoding="utf-8")
    git_commit_all(repo, "side")
    git_run(repo, "checkout", "main")
    (repo / "src" / "ok.py").write_text("main\n", encoding="utf-8")
    git_commit_all(repo, "main-edit")
    merge = subprocess.run(["git", "-C", str(repo), "merge", "side"], capture_output=True)
    assert merge.returncode != 0
    assert [i.actual for i in _eval(repo, lease).issues] == ["unsupported-index"]
    git_run(repo, "merge", "--abort")
    git_run(repo, "reset", "--hard", head)

    # L78: Changed gitlink under diff.ignoreSubmodules=all & submodule.<name>.ignore=all
    sub_src = tmp_path / "sub_origin"
    sub_h1 = git_init_and_commit(sub_src, {"m.txt": "v1\n"})
    git_run(repo, "-c", "protocol.file.allow=always", "submodule", "add", str(sub_src), "deps/sub")
    head_sub = git_commit_all(repo, "add submodule")
    git_run(repo, "config", "diff.ignoreSubmodules", "all")
    git_run(repo, "config", "submodule.deps/sub.ignore", "all")
    # Advance submodule commit without staging -> dirty/changed gitlink must still be observed
    sub_wt = repo / "deps" / "sub"
    git_run(sub_wt, "config", "user.email", "dev@example.com")
    git_run(sub_wt, "config", "user.name", "Test")
    (sub_wt / "m.txt").write_text("v2\n", encoding="utf-8")
    git_commit_all(sub_wt, "advance sub")
    lease_sub = _make_lease(ext, head_sub, ["src/**"], name="sub.toml")
    res78 = _eval(repo, lease_sub)
    assert sub_h1 and [(i.rule, i.file) for i in res78.issues] == [("goodfence-lease-out-of-scope", "deps/sub")]


def test_l47_l51_l56_l82_l86_bases_sha256_empty_unborn_and_ci(tmp_path: Path) -> None:
    """L47-L51, L56, L82-L86: Symbolic/qualified/ambiguous/tag/blob/SHA-256/empty/unborn bases and CI tree reuse."""
    repo = tmp_path / "repo"
    head = git_init_and_commit(repo, {"src/a.py": "v1\n", "docs/b.md": "b\n"})
    ext = _priv_dir(tmp_path)

    # L47: unresolved base
    assert [i.actual for i in _eval(repo, _make_lease(ext, "no-such-ref", ["src/**"], name="l47.toml")).issues] == ["invalid-base"]

    # L49: blob OID, tree OID, and annotated tag object OID rejected as full OID base
    blob_oid = git_run(repo, "rev-parse", "HEAD:src/a.py").stdout.strip()
    tree_oid = git_run(repo, "rev-parse", "HEAD^{tree}").stdout.strip()
    git_run(repo, "tag", "-a", "v1-tag", "-m", "annotated", head)
    tag_oid = git_run(repo, "rev-parse", "refs/tags/v1-tag").stdout.strip()
    assert tag_oid != head
    for bad_oid in (blob_oid, tree_oid, tag_oid):
        assert [i.actual for i in _eval(repo, _make_lease(ext, bad_oid, ["src/**"], name="bad_oid.toml")).issues] == ["invalid-base"]
    # Symbolic annotated tag ref peels to commit and succeeds
    assert _eval(repo, _make_lease(ext, "v1-tag", ["src/**"], name="sym_tag.toml")).base == head

    # L50 / L82: same-name branch and tag pointing at SAME OID -> ambiguous-base
    git_run(repo, "tag", "main", head)
    assert [i.actual for i in _eval(repo, _make_lease(ext, "main", ["src/**"], name="amb.toml")).issues] == ["ambiguous-base"]
    # Qualified refs/heads/main is unambiguous!
    assert _eval(repo, _make_lease(ext, "refs/heads/main", ["src/**"], name="qual.toml")).base == head

    # L83: Prefix enumeration (refs/heads/a vs refs/heads/a/b) exact matching only (decoder fixture + real ref)
    fake_raw = f"refs/heads/a\0{head}\0\nrefs/heads/a/b\0{'c' * 40}\0\n".encode()
    assert _decode_for_each_ref(fake_raw, ("refs/heads/a",), 40) == head
    assert _decode_for_each_ref(fake_raw, ("refs/heads/a/b",), 40) == "c" * 40
    with pytest.raises(LeaseInputError) as no_prefix:
        _decode_for_each_ref(f"refs/heads/a/b\0{head}\0\n".encode(), ("refs/heads/a",), 40)
    assert no_prefix.value.reason == "invalid-base"
    with pytest.raises(LeaseInputError) as dup_ref:
        _decode_for_each_ref(f"refs/heads/a\0{head}\0\nrefs/heads/a\0{head}\0\n".encode(), ("refs/heads/a",), 40)
    assert dup_ref.value.reason == "incomplete-comparison"

    # L51 & L56: CI expected_base mismatch, candidate_tree ignores untracked, injected Comparison reused
    (repo / "src" / "a.py").write_text("v2\n", encoding="utf-8")
    head2 = git_commit_all(repo, "edit a")
    (repo / "untracked_secret.txt").write_text("ignored in CI\n", encoding="utf-8")
    ci_lease = _make_lease(ext, head, ["src/**"], name="ci.toml")
    with open_lease_session(str(repo), str(ci_lease)) as sess:
        res_mis = check_lease(sess, expected_base=head2, candidate_tree=head2)
        assert [i.actual for i in res_mis.issues] == ["base-mismatch"]
        res_ci = check_lease(sess, expected_base=head, candidate_tree=head2)
        assert res_ci.issues == () and res_ci.touched_files == 1
        # Reuse injected Comparison with zero extra git diff (including C100 copy check L26-L27!)
        injected = Comparison(head, head2, (("C100", "docs/b.md", "src/copied.py"),), (), frozenset())
        res_inj = check_lease(sess, expected_base=head, candidate_tree=head2, comparison=injected)
        assert [(i.rule, i.file) for i in res_inj.issues] == [("goodfence-lease-out-of-scope", "docs/b.md")]

    # L84: SHA-256 repository (64-hex valid, 40-hex prefix rejected)
    repo256 = tmp_path / "repo256"
    repo256.mkdir()
    git_run(repo256, "init", "--object-format=sha256", "-b", "main")
    git_run(repo256, "config", "user.email", "dev@example.com")
    git_run(repo256, "config", "user.name", "Test")
    (repo256 / "a.py").write_text("x = 1\n", encoding="utf-8")
    git_run(repo256, "add", "a.py")
    git_run(repo256, "commit", "-m", "init256")
    oid256 = git_run(repo256, "rev-parse", "HEAD").stdout.strip()
    assert len(oid256) == 64
    assert _eval(repo256, _make_lease(ext, oid256, ["a.py"], name="s256_ok.toml")).base == oid256
    bad256 = _make_lease(ext, oid256[:40], ["a.py"], name="s256_40.toml")
    assert [i.actual for i in _eval(repo256, bad256).issues] == ["invalid-base"]

    # L85 & L86: Unborn HEAD invalid; empty committed tree valid
    empty_repo = tmp_path / "empty_repo"
    empty_repo.mkdir()
    git_run(empty_repo, "init", "-b", "main")
    git_run(empty_repo, "config", "user.email", "dev@example.com")
    git_run(empty_repo, "config", "user.name", "Test")
    assert [i.actual for i in _eval(empty_repo, _make_lease(ext, "HEAD", ["**"], name="unborn.toml")).issues] == ["invalid-base"]
    git_run(empty_repo, "commit", "--allow-empty", "-m", "empty tree")
    empty_oid = git_run(empty_repo, "rev-parse", "HEAD").stdout.strip()
    res_empty = _eval(empty_repo, _make_lease(ext, empty_oid, ["**"], name="empty_ok.toml"))
    assert res_empty.base == empty_oid and res_empty.issues == ()


def test_l43_l68_l70_l87_l88_quiescence_security_and_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """L43, L68-L70, L87-L88: Unreadable dir, quiescence, output==lease, timeout/stderr reaping, index.lock, drivers, excludes."""
    repo = tmp_path / "repo"
    head = git_init_and_commit(repo, {"src/a.py": "v1\n"})
    ext = _priv_dir(tmp_path)
    lease_p = _make_lease(ext, head, ["src/**"])

    # L43: unreadable untracked directory triggers warning -> incomplete-comparison
    secret_dir = repo / "unreadable_dir"
    secret_dir.mkdir(mode=0o700)
    (secret_dir / "f.py").write_text("x\n", encoding="utf-8")
    os.chmod(secret_dir, 0o000)
    try:
        if not os.access(secret_dir, os.R_OK):
            assert [i.actual for i in _eval(repo, lease_p).issues] == ["incomplete-comparison"]
    finally:
        os.chmod(secret_dir, 0o700)
        (secret_dir / "f.py").unlink()
        secret_dir.rmdir()

    # L68: lease replaced after evaluation before verify/publication -> changed-during-read
    out_p = ext / "report.json"
    with open_lease_session(str(repo), str(lease_p), output_path=str(out_p)) as sess:
        assert check_lease(sess).issues == ()
        rep = _make_lease(ext, head, ["other/**"], name="swap.toml")
        os.replace(rep, lease_p)
        with pytest.raises(LeaseInputError) as chg:
            sess.verify()
        assert chg.value.reason == "changed-during-read"
        with pytest.raises(LeaseInputError) as pub_chg:
            sess.output.verify()
        assert pub_chg.value.reason == "changed-during-read"
    assert not out_p.exists()
    lease_p = _make_lease(ext, head, ["src/**"])

    # Lease replaced during session before check_lease returns -> caught by check_lease final _verify_state.
    with open_lease_session(str(repo), str(lease_p)) as sess:
        rep2 = _make_lease(ext, head, ["other/**"], name="swap2.toml")
        os.replace(rep2, lease_p)
        assert [i.actual for i in check_lease(sess).issues] == ["changed-during-read"]
    lease_p = _make_lease(ext, head, ["src/**"])

    # L69 / L70: missing repository + output==lease refuses session and leaves lease untouched
    orig_bytes = lease_p.read_bytes()
    with pytest.raises(LeaseInputError):
        open_lease_session(str(tmp_path / "no_such_repo"), str(lease_p), output_path=str(lease_p))
    assert lease_p.read_bytes() == orig_bytes
    with pytest.raises(LeaseInputError) as alias_err:
        open_lease_session(str(repo), str(lease_p), output_path=str(lease_p))
    assert alias_err.value.reason == "unsafe-file" and lease_p.read_bytes() == orig_bytes

    # L88: index changed during session detected; index.lock & sparseCheckout rejected
    with open_lease_session(str(repo), str(lease_p)) as sess:
        (repo / "src" / "a.py").write_text("v2\n", encoding="utf-8")
        git_run(repo, "add", "src/a.py")
        assert [i.actual for i in check_lease(sess).issues] == ["changed-during-read"]
    git_run(repo, "reset", "--hard", head)

    lock = repo / ".git" / "index.lock"
    lock.write_bytes(b"")
    try:
        assert [i.actual for i in _eval(repo, lease_p).issues] == ["unsupported-index"]
    finally:
        lock.unlink()

    git_run(repo, "config", "core.sparseCheckout", "true")
    try:
        assert [i.actual for i in _eval(repo, lease_p).issues] == ["unsupported-index"]
    finally:
        git_run(repo, "config", "--unset", "core.sparseCheckout")

    # Malicious filter driver neutralized (never executed!)
    pwn = tmp_path / "pwned"
    git_run(repo, "config", "filter.evil.clean", f"touch {pwn}")
    git_run(repo, "config", "filter.evil.smudge", f"touch {pwn}")
    (repo / ".gitattributes").write_text("*.py filter=evil\n", encoding="utf-8")
    (repo / "src" / "a.py").write_text("trigger\n", encoding="utf-8")
    _eval(repo, lease_p)
    assert not pwn.exists()
    git_run(repo, "config", "--remove-section", "filter.evil")
    (repo / ".gitattributes").unlink()
    git_run(repo, "checkout", "--", "src/a.py")

    # Ambient core.excludesFile preserved
    fake_home = _priv_dir(tmp_path, "fake_home")
    excl = fake_home / "global_ignore"
    excl.write_text("*.globign\n", encoding="utf-8")
    (fake_home / ".gitconfig").write_text(f"[core]\n\texcludesFile = {excl}\n", encoding="utf-8")
    (repo / "ignored.globign").write_text("x\n", encoding="utf-8")
    try:
        with monkeypatch.context() as mp:
            mp.setenv("HOME", str(fake_home))
            mp.delenv("XDG_CONFIG_HOME", raising=False)
            assert _eval(repo, lease_p).issues == ()
    finally:
        (repo / "ignored.globign").unlink()

    # L87: Child timeout and stderr > 64 KiB overflow -> invalid + all children reaped
    with pytest.raises(LeaseInputError) as t_err:
        _run_git_batch([([sys.executable, "-c", "import time; time.sleep(10)"], os.environ.copy(), 1024)], time.monotonic() + 0.1)
    assert t_err.value.reason == "timeout"

    with pytest.raises(LeaseInputError) as e_err:
        _run_git_batch([([sys.executable, "-c", "import sys; sys.stderr.buffer.write(b'x' * 131072)"], os.environ.copy(), 1024)], time.monotonic() + 2.0)
    assert e_err.value.reason == "git-limit"

    # Also verify LeaseSession catches subprocess timeout as goodfence-lease-invalid(timeout)
    monkeypatch.setattr(lease_git, "LEASE_DEADLINE_SECONDS", -1.0)
    with LeaseSession(str(repo), str(lease_p)) as expired:
        assert expired.invalid_reason == "timeout"
        assert [i.actual for i in check_lease(expired).issues] == ["timeout"]
    assert lease_git.MAX_CONCURRENT_GIT == 4


def test_mc2_repo_local_config_masks_never_hide_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """MC-2: core.fileMode, core.ignoreCase, core.symlinks, checkStat/trustctime, and local excludesFile cannot mask edits."""
    ext = _priv_dir(tmp_path, "mc2_leases")
    clean_home = _priv_dir(tmp_path, "mc2_home")
    with monkeypatch.context() as mp:
        mp.setenv("HOME", str(clean_home))
        mp.delenv("XDG_CONFIG_HOME", raising=False)

        # Clean freshly git-init'd repo with default core.filemode = true stays on the config fast path.
        clean_repo = tmp_path / "clean_init"
        head_clean = git_init_and_commit(clean_repo, {"src/a.py": "x = 1\n"})
        git_run(clean_repo, "config", "core.ignorecase", "false")
        _, ok_fast = lease_git._scan_config(
            str(clean_repo / ".git/config"),
            lease_git._LOC_BAD_SEC, lease_git._LOC_BAD_KEY, lease_git._LOC_EXACT,
        )
        assert ok_fast is True
        assert _eval(clean_repo, _make_lease(ext, head_clean, ["src/**"], name="clean.toml")).issues == ()

        def _mk_case(name: str):
            r = tmp_path / name
            (r / "scripts").mkdir(parents=True)
            (r / "src").mkdir()
            (r / "scripts/door.sh").write_text("door\n" * 9, encoding="utf-8")
            (r / "src/a.py").write_text("a\n", encoding="utf-8")
            os.symlink("door.sh", r / "scripts/ln")
            git_run(r, "init", "-q", "-b", "main")
            git_run(r, "config", "user.email", "t@example.com")
            git_run(r, "config", "user.name", "Test")
            git_run(r, "add", ".")
            git_run(r, "commit", "-qm", "init")
            head = git_run(r, "rev-parse", "HEAD").stdout.strip()
            return r, _make_lease(ext, head, ["src/**"], name=f"{name}.toml")

        # 1. core.fileMode=false cannot mask chmod +x
        r1, l1 = _mk_case("filemode")
        git_run(r1, "config", "core.fileMode", "false")
        os.chmod(r1 / "scripts/door.sh", 0o755)
        assert [i.file for i in _eval(r1, l1).issues] == ["scripts/door.sh"]

        # 2. core.ignoreCase=true cannot mask case-variant untracked file
        r2, l2 = _mk_case("ignorecase")
        git_run(r2, "config", "core.ignoreCase", "true")
        (r2 / "scripts/DOOR.sh").write_text("evil\n", encoding="utf-8")
        want_case = (
            ["scripts/door.sh"]
            if os.path.samestat(os.lstat(r2 / "scripts/DOOR.sh"), os.lstat(r2 / "scripts/door.sh"))
            else ["scripts/DOOR.sh"]
        )
        assert [i.file for i in _eval(r2, l2).issues] == want_case

        # 3. core.symlinks=false cannot mask symlink -> regular file with identical target text
        r3, l3 = _mk_case("symlinks")
        git_run(r3, "config", "core.symlinks", "false")
        (r3 / "scripts/ln").unlink()
        (r3 / "scripts/ln").write_text("door.sh", encoding="utf-8")
        assert [i.file for i in _eval(r3, l3).issues] == ["scripts/ln"]

        # 4. core.checkStat=minimal + core.trustctime=false cannot mask same-size mtime-restored edit
        r4, l4 = _mk_case("checkstat")
        git_run(r4, "config", "core.checkStat", "minimal")
        git_run(r4, "config", "core.trustctime", "false")
        door = r4 / "scripts/door.sh"
        st = os.stat(door)
        with open(door, "r+", encoding="utf-8") as fh:
            fh.write("EVIL\n")
        os.utime(door, ns=(st.st_atime_ns, st.st_mtime_ns))
        assert [i.file for i in _eval(r4, l4).issues] == ["scripts/door.sh"]

        # 5. Repo-local core.excludesFile cannot hide untracked files when no ambient excludesFile exists
        r5, l5 = _mk_case("local_excludes")
        ex_file = ext / "local_excl"
        ex_file.write_text("evil.py\n", encoding="utf-8")
        git_run(r5, "config", "core.excludesFile", str(ex_file))
        (r5 / "evil.py").write_text("x\n", encoding="utf-8")
        assert [i.file for i in _eval(r5, l5).issues] == ["evil.py"]


def test_r3_mc4_head_pinning_mc1_membership_and_index_sig_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MC-4, MC-1, SC-2: HEAD is pinned before parallel diffs; forbid_new uses <=4 children; index read binds to admin."""
    ext = _priv_dir(tmp_path, "r3_leases")
    repo = tmp_path / "head_repo"
    head1 = git_init_and_commit(repo, {"src/a.py": "a = 1\n" * 20, "src/b.py": "b = 1\n" * 20})
    (repo / "evil.py").write_text("evil = 1\n", encoding="utf-8")
    head2 = git_commit_all(repo, "add evil")
    git_run(repo, "update-ref", "refs/heads/main", head1)

    # MC-4: LeaseSession(..., defer_resolve=True) MUST pin HEAD immediately (never deferring HEAD to parallel diffs).
    l_head = _make_lease(ext, "HEAD", ["src/**"], name="head.toml")
    with LeaseSession(str(repo), str(l_head), defer_resolve=True) as sess:
        assert sess.base_oid == head1, (sess.invalid_reason, sess.invalid_detail)
        # Even if HEAD moves to head2 before check_lease runs, diffs compare against pinned head1 (never false clean).
        git_run(repo, "update-ref", "refs/heads/main", head2)
        res = check_lease(sess)
        assert res.base == head1
        assert [(i.rule, i.file) for i in res.issues] == [("goodfence-lease-out-of-scope", "evil.py")]

    # Reset cleanly to head1 and verify MC-1: forbid_new_files derives base_present with <=4 Git children.
    git_run(repo, "reset", "--hard", head1)
    l_fn = _make_lease(ext, head1, ["**"], forbid_new=True, name="forbid_new.toml")
    # 1) git rm --cached leaves src/a.py untracked on disk -> present in base via staged D (NOT new).
    git_run(repo, "rm", "--cached", "src/a.py")
    # 2) git rm --cached + copy to src/c.py makes src/b.py a staged R source left untracked -> NOT new; src/c.py IS new.
    git_run(repo, "rm", "--cached", "src/b.py")
    (repo / "src/c.py").write_text("b = 1\n" * 20, encoding="utf-8")
    git_run(repo, "add", "src/c.py")
    (repo / "brand_new.py").write_text("new\n", encoding="utf-8")

    spawned = 0
    real_spawn = lease_git._spawn_child
    def _counting_spawn(cmd, env):
        nonlocal spawned
        spawned += 1
        return real_spawn(cmd, env)
    with monkeypatch.context() as mp:
        mp.setattr(lease_git.git_records, "ambient_paths", lambda: ())
        mp.setattr(lease_git, "_spawn_child", _counting_spawn)
        with LeaseSession(str(repo), str(l_fn), defer_resolve=True) as sess_fn:
            res_fn = check_lease(sess_fn)
    assert spawned <= 4
    assert [(i.rule, i.file) for i in res_fn.issues] == [
        ("goodfence-lease-new-file-forbidden", "brand_new.py"),
        ("goodfence-lease-new-file-forbidden", "src/c.py"),
    ]

    # SC-2: _validate_live_index binds the read index directly to admin.index_sig.
    git_run(repo, "reset", "--hard", head1)
    (repo / "brand_new.py").unlink()
    admin = lease_git._inspect_repo_admin(str(repo))
    (repo / "src/a.py").write_text("changed\n", encoding="utf-8")
    git_run(repo, "add", "src/a.py")
    with pytest.raises(LeaseInputError) as idx_chg:
        lease_git._validate_live_index(admin, 20)
    assert idx_chg.value.reason == "changed-during-read"

    # Cross-platform subprocess.Popen fallback works identically when os.posix_spawn is absent.
    with monkeypatch.context() as mp:
        mp.delattr(os, "posix_spawn", raising=False)
        res_fb = _eval(repo, _make_lease(ext, head1, ["src/**"], name="fb.toml"))
    assert res_fb.issues == () and res_fb.touched_files == 1
