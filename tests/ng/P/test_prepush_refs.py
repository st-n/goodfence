"""Byte-level protocol, independent runtime limits and CLI refusal points."""

import io
import time

import pytest

from goodfence.agent import prepush
from goodfence.agent.prepush_refs import MAX_BYTES, Refusal, RefUpdate, allowed_orphans, parse
from goodfence.cli import main


@pytest.mark.parametrize("width", [40, 64])
def test_protocol(width):
    a, b, zero = (c * width for c in (b"a", b"b", b"0"))
    tag = b"refs/tags/v1"
    line = b"HEAD " + a + b" " + tag + b" " + zero + b"\n"
    assert parse(b"", width) == []
    assert parse(line, width) == [RefUpdate(tag, a.decode(), None)]
    for src in (b"refs/heads/x", a, b"HEAD@{1 day ago}", b"refs/heads/\xff", b'refs/heads/a"$(x)'):
        update = line.replace(b"HEAD", src).replace(zero, b).replace(b"\n", b"\r\n")
        assert parse(update, width) == [RefUpdate(tag, a.decode(), b.decode())]
    for ref in (b"refs/notes/c", b"refs/heads/\xff", b"refs/for/main"):
        assert parse(line.replace(tag, ref), width)[0].remote == ref
    deletion = b"(delete) " + zero + b" refs/heads/x " + zero + b"\n"
    assert parse(deletion, width) == [RefUpdate(b"refs/heads/x", None, None)]
    update = deletion.replace(zero + b"\n", a + b"\n")
    assert parse(update + line, width) == [RefUpdate(b"refs/heads/x", None, a.decode()), *parse(line, width)]
    assert not parse(line.replace(zero, a), width)
    for bad in (line[:-1], b"\n", b"HEAD x y\n", line.replace(a, b"aaaa"), line.replace(a, a.upper()),
                line.replace(a, zero), line.replace(b"HEAD", b"(delete)"), line + line,
                line.replace(b"HEAD", b"\x7f"), b"\x00" + line, b"x" * 8192 + line,
                line.replace(b"\n", b"\r\r\n"), line.replace(b"HEAD", b"")):
        with pytest.raises(Refusal):
            parse(bad, width)
    for name in (b"main", b"refs/", b"refs/heads/..", b"refs/a.lock", b"refs/a*", b"refs//a"):
        with pytest.raises(Refusal):
            parse(line.replace(tag, name), width)
    with pytest.raises(Refusal):
        parse(line, 104 - width)


def test_bounds():
    with pytest.raises(Refusal):
        parse(b"x" * (MAX_BYTES + 1), 40)
    line = b"HEAD " + b"a" * 40 + b" refs/heads/%d " + b"0" * 40 + b"\n"
    data = b"".join(line % i for i in range(65_536))
    for count in (1_025, 5_000, 65_535, 65_536):
        assert len(parse(b"".join(line % i for i in range(count)), 40)) == count
    assert len(parse(data + line.replace(b"heads", b"notes") % 0, 40)) == 65_537
    for name in (b"heads", b"tags"):
        with pytest.raises(Refusal, match="too many"):
            parse(data + line.replace(b"heads", name) % 65_536, 40)


def test_ref_law_and_deadline(capsys, monkeypatch):
    for value in (["*"], ["refs/heads/release*"], ["refs/heads/[ab]"], "refs/heads/main", [4]):
        with pytest.raises(Refusal):
            allowed_orphans({"hooks": {"allow_orphan_refs": value}})
    assert prepush.run_hook_pre_push(data=b"", timeout=0) == 2
    assert "deadline exceeded" in capsys.readouterr().err
    monkeypatch.setattr(prepush, "_push", lambda *a: time.sleep(0.02) or 0)
    assert prepush.run_hook_pre_push(data=b"test", timeout=0.001) == 2
    assert "deadline exceeded" in capsys.readouterr().err


def test_cli_remote_arguments_are_opaque(capsys, monkeypatch):
    secret = "https://a:secret@invalid.example"
    monkeypatch.setattr(prepush.sys, "stdin", io.StringIO())
    monkeypatch.setattr(prepush, "_read_updates", lambda _: b"")
    for name in ("--root", "--repo", "--head", "--help"):
        assert main(["hook", "pre-push", name, secret]) == 0
    assert main(["hook", "pre-push", "--repo", "x", secret]) == 2
    output = capsys.readouterr()
    assert "secret" not in output.out + output.err


@pytest.mark.parametrize("command", ["lease-check", "check"])
def test_cli_exception_boundary(monkeypatch, capsys, command):
    from goodfence import cli_full, lease_git

    module, fn = (lease_git, "run_lease_check") if command == "lease-check" else (cli_full, "run_full_cli")
    def dispatch(*args, **kwargs):
        if failure:
            raise failure
        return 1

    monkeypatch.setattr(module, fn, dispatch)
    failure = None
    assert main([command]) == 1
    failure = RuntimeError("private text")
    assert main([command]) == 2
    assert capsys.readouterr().err == "ERROR: internal error (RuntimeError)\n"
    for failure in (KeyboardInterrupt(), SystemExit(7)):
        with pytest.raises(type(failure)):
            main([command])


def test_load_toml_i64_and_depth_guard():
    import tomllib
    from goodfence.agent.prepush_refs import load_toml

    assert load_toml(f"a = {(1 << 63) - 1}\nb = {-(1 << 63)}\n") == {
        "a": (1 << 63) - 1, "b": -(1 << 63),
    }
    for bad in (
        "fail_lines = 99999999999999999999\n",
        f"x = {1 << 63}\n",
        f"x = {-(1 << 63) - 1}\n",
        "x = " + "[" * 5000 + "]" * 5000 + "\n",
    ):
        with pytest.raises(tomllib.TOMLDecodeError):
            load_toml(bad)


def test_canonical_remote_url_identity_and_forks(tmp_path):
    from goodfence.agent.prepush_refs import same_remote_url

    repo = tmp_path / "repo"
    repo.mkdir()
    bare = tmp_path / "origin.git"
    bare.mkdir()
    fork = tmp_path / "fork.git"
    fork.mkdir()
    link = tmp_path / "link.git"
    link.symlink_to(bare)

    # Network URLs: GitHub SSH / HTTPS / ssh.github.com:443 / percent-encoded / casefolded
    gh = "https://github.com/Org/Repo.git"
    for same in (
        "git@github.com:org/repo",
        "https://user:pass@GitHub.COM:443/org/repo/",
        "ssh://git@ssh.github.com:443/org//repo/.git",
        "https://github.com/org/%72epo.git/.",
    ):
        assert same_remote_url(gh, same, repo), same
    assert not same_remote_url(gh, "https://github.com/fork/repo.git", repo)
    assert not same_remote_url(gh, "https://github.com:8443/org/repo.git", repo)

    # Local paths: file://, trailing /, //, /., relative, symlink vs fork
    for same in (
        f"{bare}/", f"{bare}/.", f"file://{bare}", f"file://localhost{bare}/",
        "../origin.git", str(link), str(tmp_path / "origin"),
    ):
        assert same_remote_url(str(bare), same, repo), same
    assert not same_remote_url(str(bare), str(fork), repo)


def test_audit_records_strips_utf8_bom_and_help1_non_tty(monkeypatch):
    from goodfence.agent.prepush_refs import audit_records

    out = b"\xef\xbb\xbfpkg/a.py\0filter\0unspecified\0pkg/a.py\0working-tree-encoding\0unspecified\0"
    audit_records([b"pkg/a.py"], out)
    bad = b"\xef\xbb\xbfpkg/a.py\0filter\0x\0pkg/a.py\0working-tree-encoding\0unspecified\0"
    with pytest.raises(ValueError, match="filter"):
        audit_records([b"pkg/a.py"], bad)

    monkeypatch.setattr("sys.stdin", io.StringIO("junk\n"))
    assert main(["hook", "pre-push", "-h"]) == 2


def _git_out(repo, *args, data=None):
    import subprocess

    return subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), *args],
        input=data, check=True, capture_output=True,
    ).stdout.decode("ascii").strip()


def _mk_tree(repo, entries):
    payload = b"".join(f"{mode} {kind} {oid}\t{name}\0".encode("utf-8") for mode, kind, oid, name in entries)
    return _git_out(repo, "mktree", "-z", data=payload)


def _mk_commit(repo, tree_oid, parents=(), msg="c"):
    args = ["commit-tree", tree_oid]
    for p in parents:
        args += ["-p", p]
    return _git_out(repo, *args, "-m", msg)


def _repo_snap(root):
    import hashlib

    snap = {}
    for path in root.rglob("*"):
        st = path.lstat()
        digest = hashlib.sha256(path.read_bytes()).digest() if path.is_file() and not path.is_symlink() else None
        snap[path] = (st.st_mode, st.st_mtime_ns, digest)
    return snap


@pytest.mark.parametrize("fmt", ["sha1", "sha256"])
def test_policies_portable_tree_inspection_and_no_objectmode(tmp_path, monkeypatch, fmt):
    from goodfence import git_io

    repo = tmp_path / f"pol_{fmt}"
    repo.mkdir()
    _git_out(repo, "init", "-q", "-b", "main", f"--object-format={fmt}")
    _git_out(repo, "config", "user.email", "t@example.invalid")
    _git_out(repo, "config", "user.name", "Test")
    _git_out(repo, "remote", "add", "origin", str(tmp_path / "remote.git"))

    cfg_blob = _git_out(repo, "hash-object", "-w", "--stdin",
                        data=b'schema = 1\nmode = "team"\ntarget = "origin/main"\nlanguages = ["python"]\n')
    base_blob = _git_out(repo, "hash-object", "-w", "--stdin", data=b'schema = 1\ndetector = "goodfence/2"\n')
    dummy_blob = _git_out(repo, "hash-object", "-w", "--stdin", data=b"x\n")
    link_blob = _git_out(repo, "hash-object", "-w", "--stdin", data=b"other\n")
    sub_tree = _mk_tree(repo, [("100644", "blob", cfg_blob, "nested")])

    # 1. Valid policy (regular 100644 config + executable 100755 baseline)
    gf_valid = _mk_tree(repo, [("100644", "blob", cfg_blob, "config.toml"), ("100755", "blob", base_blob, "baseline.toml")])
    c_valid = _mk_commit(repo, _mk_tree(repo, [("040000", "tree", gf_valid, ".goodfence")]), msg="valid")

    # 2. `.goodfence` itself is a symlink (120000)
    c_dir_link = _mk_commit(repo, _mk_tree(repo, [
        ("120000", "blob", link_blob, ".goodfence"),
        ("040000", "tree", gf_valid, "other"),
    ]), msg="dir-link")

    # 3. `.goodfence/config.toml` is a symlink (120000) and no valid baseline
    gf_cfg_link = _mk_tree(repo, [("120000", "blob", cfg_blob, "config.toml")])
    c_cfg_link = _mk_commit(repo, _mk_tree(repo, [("040000", "tree", gf_cfg_link, ".goodfence")]), msg="cfg-link")

    # 4. `.goodfence/config.toml` is a subtree (040000)
    gf_cfg_sub = _mk_tree(repo, [("040000", "tree", sub_tree, "config.toml")])
    c_cfg_sub = _mk_commit(repo, _mk_tree(repo, [("040000", "tree", gf_cfg_sub, ".goodfence")]), msg="cfg-sub")

    # 5. Oversized `.goodfence` tree (> 64 KiB) with valid config+baseline and symlinked waivers.toml
    big_entries = [
        ("100644", "blob", cfg_blob, "config.toml"),
        ("100644", "blob", base_blob, "baseline.toml"),
        ("120000", "blob", link_blob, "waivers.toml"),
    ] + [("100644", "blob", dummy_blob, f"pad_{i:04d}_{'x' * 24}") for i in range(1800)]
    gf_big = _mk_tree(repo, big_entries)
    assert int(_git_out(repo, "cat-file", "-s", gf_big)) > (1 << 16)
    c_big = _mk_commit(repo, _mk_tree(repo, [("040000", "tree", gf_big, ".goodfence")]), msg="big")

    seen_ls_tree = []
    orig_git = git_io._git

    def spy_git(root, args, *a, **kw):
        assert all("objectmode" not in str(arg) for arg in args), args
        if args and args[0] == "ls-tree":
            seen_ls_tree.append(list(args))
        return orig_git(root, args, *a, **kw)

    monkeypatch.setattr(git_io, "_git", spy_git)
    git = prepush.Git(repo)
    tips = {"v": c_valid, "dl": c_dir_link, "cl": c_cfg_link, "cs": c_cfg_sub, "big": c_big}
    found, invalid = prepush._policies(git, tips, set(), {"origin"})

    assert found == {c_valid: prepush.Target("origin", "main"), c_big: prepush.Target("origin", "main")}
    assert invalid == set()
    assert len(seen_ls_tree) == 1 and gf_big in seen_ls_tree[0]


@pytest.mark.parametrize("fmt", ["sha1", "sha256"])
def test_merge_git239_fallback_parity_and_immutability(tmp_path, monkeypatch, fmt):
    from goodfence import git_io

    repo = tmp_path / f"mrg_{fmt}"
    repo.mkdir()
    _git_out(repo, "init", "-q", "-b", "main", f"--object-format={fmt}")
    _git_out(repo, "config", "user.email", "t@example.invalid")
    _git_out(repo, "config", "user.name", "Test")

    def blob(text):
        return _git_out(repo, "hash-object", "-w", "--stdin", data=text.encode("utf-8"))

    b0 = blob("0\n")
    t_base = _mk_tree(repo, [("100644", "blob", b0, n) for n in ("a.py", "b.py", "c.py")])
    c_base = _mk_commit(repo, t_base, msg="base")

    # Clean merge: tip edits a.py, head edits b.py
    c_clean_tip = _mk_commit(repo, _mk_tree(repo, [
        ("100644", "blob", blob("tip\n"), "a.py"), ("100644", "blob", b0, "b.py"), ("100644", "blob", b0, "c.py"),
    ]), [c_base], msg="clean-tip")
    c_clean_head = _mk_commit(repo, _mk_tree(repo, [
        ("100644", "blob", b0, "a.py"), ("100644", "blob", blob("head\n"), "b.py"), ("100644", "blob", b0, "c.py"),
    ]), [c_base], msg="clean-head")

    # Conflicting merge: both edit c.py differently
    c_conf_tip = _mk_commit(repo, _mk_tree(repo, [
        ("100644", "blob", b0, "a.py"), ("100644", "blob", b0, "b.py"), ("100644", "blob", blob("tip\n"), "c.py"),
    ]), [c_base], msg="conf-tip")
    c_conf_head = _mk_commit(repo, _mk_tree(repo, [
        ("100644", "blob", b0, "a.py"), ("100644", "blob", b0, "b.py"), ("100644", "blob", blob("head\n"), "c.py"),
    ]), [c_base], msg="conf-head")

    # Criss-cross merge: two merge bases (c_clean_tip, c_clean_head), each merged into opposite sides
    t_both = _mk_tree(repo, [
        ("100644", "blob", blob("tip\n"), "a.py"), ("100644", "blob", blob("head\n"), "b.py"), ("100644", "blob", b0, "c.py"),
    ])
    c_cc_tip = _mk_commit(repo, _mk_tree(repo, [
        ("100644", "blob", blob("tip\n"), "a.py"), ("100644", "blob", blob("head\n"), "b.py"),
        ("100644", "blob", b0, "c.py"), ("100644", "blob", blob("t\n"), "t.py"),
    ]), [c_clean_tip, c_clean_head], msg="cc-tip")
    c_cc_head = _mk_commit(repo, _mk_tree(repo, [
        ("100644", "blob", blob("tip\n"), "a.py"), ("100644", "blob", blob("head\n"), "b.py"),
        ("100644", "blob", b0, "c.py"), ("100644", "blob", blob("h\n"), "h.py"),
    ]), [c_clean_head, c_clean_tip], msg="cc-head")

    common = repo / ".git"
    before = _repo_snap(repo)

    def run_all():
        with prepush._private_view(common, fmt, c_clean_head) as view:
            r_clean = prepush._merge(view, c_clean_head, c_clean_tip, [c_base])
            conf_tree, conf_paths = prepush._merge(view, c_conf_head, c_conf_tip, [c_base])
            conf_non_conflict = {p: row for p, row in prepush._entries(view, conf_tree).items() if p not in conf_paths}
            conf_overlaid = view.text("rev-parse", prepush._overlay(
                view, conf_tree, prepush._entries(view, c_conf_head), conf_paths,
            ) + "^{tree}")
            bases = (view.text("merge-base", "--all", c_cc_head, c_cc_tip) or "").splitlines()
            assert len(bases) == 2
            anc, anc_paths = prepush._ancestor(view, bases)
            anc_tree = view.text("rev-parse", f"{anc}^{{tree}}")
            r_cc = prepush._merge(view, c_cc_head, c_cc_tip, [anc])
            return r_clean, (conf_paths, conf_non_conflict, conf_overlaid), (anc_tree, anc_paths), r_cc

    direct = run_all()
    assert direct[0] == (t_both, set())
    assert direct[1][0] == {b"c.py"}
    assert direct[2][1] == set() and direct[3][1] == set()

    orig_git = git_io._git
    intercepted = 0

    def fake_git239(root, args, *a, **kw):
        nonlocal intercepted
        if args and args[0] == "merge-tree" and any(str(x).startswith("--merge-base=") for x in args):
            intercepted += 1
            return 129, b"", b"error: unknown option `merge-base='\n"
        return orig_git(root, args, *a, **kw)

    monkeypatch.setattr(git_io, "_git", fake_git239)
    fallback = run_all()
    assert intercepted == 4  # clean + conflict + criss-cross _ancestor + criss-cross _merge
    assert fallback == direct
    assert _repo_snap(repo) == before


@pytest.mark.parametrize("fmt", ["sha1", "sha256"])
def test_policies_nonstandard_regular_modes_duplicates_and_bad_objects(tmp_path, fmt):
    repo = tmp_path / f"pol_m1_{fmt}"
    repo.mkdir()
    _git_out(repo, "init", "-q", "-b", "main", f"--object-format={fmt}")
    _git_out(repo, "config", "user.email", "t@example.invalid")
    _git_out(repo, "config", "user.name", "Test")
    _git_out(repo, "remote", "add", "origin", str(tmp_path / f"rem_{fmt}.git"))

    def blob(text):
        return _git_out(repo, "hash-object", "-w", "--stdin", data=text.encode("utf-8"))

    def raw_tree(items):
        body = b"".join(f"{mode} {name}\0".encode("ascii") + bytes.fromhex(oid) for mode, name, oid in items)
        return _git_out(repo, "hash-object", "-t", "tree", "-w", "--stdin", "--literally", data=body)

    cfg = blob('schema = 1\nmode = "team"\ntarget = "origin/main"\nlanguages = ["python"]\n')
    base = blob('schema = 1\ndetector = "goodfence/2"\n')
    good_py = blob("def ok():\n    return 1\n")
    bad_py = blob("def ok():\n    return 1  # noqa: E501\n")
    pad = blob("x\n")
    sub_tree = _mk_tree(repo, [("100644", "blob", pad, "x")])
    pad_items = [("100644", f"p{i:04d}.txt", pad) for i in range(2500)]

    git = prepush.Git(repo)
    # 1. Non-standard & >7-digit regular modes accepted in BOTH small and >64 KiB trees
    long_reg_mode = "1" + ("0" * 20) + "100644"
    for mode in ("100664", "100600", "100777", "10100644", long_reg_mode):
        gf_small = raw_tree(sorted([(mode, "baseline.toml", base), (mode, "config.toml", cfg)], key=lambda x: x[1]))
        gf_big = raw_tree(sorted([(mode, "baseline.toml", base), (mode, "config.toml", cfg), *pad_items], key=lambda x: x[1]))
        c_small = _mk_commit(repo, _mk_tree(repo, [("040000", "tree", gf_small, ".goodfence")]))
        c_big = _mk_commit(repo, _mk_tree(repo, [("040000", "tree", gf_big, ".goodfence")]))
        found, invalid = prepush._policies(git, {"s": c_small, "b": c_big}, set(), {"origin"})
        assert found == {c_small: prepush.Target("origin", "main"), c_big: prepush.Target("origin", "main")}
        assert invalid == set()

    # Live end-to-end run_hook_pre_push(["--head"]) MUST enforce (rc=1) on 100664, 10100644, and 27-digit modes
    for mode in ("100664", "10100644", long_reg_mode):
        gf_m = raw_tree(sorted([(mode, "baseline.toml", base), (mode, "config.toml", cfg)], key=lambda x: x[1]))
        c_target = _mk_commit(repo, _mk_tree(repo, [("040000", "tree", gf_m, ".goodfence"), ("100644", "blob", good_py, "a.py")]))
        c_bad_head = _mk_commit(repo, _mk_tree(repo, [("040000", "tree", gf_m, ".goodfence"), ("100644", "blob", bad_py, "a.py")]), [c_target])
        _git_out(repo, "update-ref", "refs/remotes/origin/main", c_target)
        _git_out(repo, "update-ref", "refs/heads/main", c_bad_head)
        assert prepush.run_hook_pre_push(["--head"], repo=repo) == 1
        # Also verify read_policy_tree_listings does not OverflowError on 27-digit modes (R-b)
        from goodfence.agent import prepush_refs as _pr
        from goodfence.git_io import cat_file_batch_check as _batch_check
        from goodfence.impact import _git as _impact_git
        from goodfence.policy_diff import POLICY_FILES as _PF, policy_listing_signature as _sig
        listings, sigs, _ = _pr.read_policy_tree_listings(
            repo, [gf_m, None], [c_target], 0, 128, _PF, 1 << 20, lambda: None,
            _impact_git, _batch_check, _sig, prepush.Refusal,
        )
        assert gf_m in listings and gf_m in sigs

    # 2. Duplicate policy entries (symlink+regular and regular+regular) refused in BOTH small and >64 KiB trees
    for dup_pair in ([("120000", "config.toml", cfg), ("100644", "config.toml", cfg)],
                     [("100644", "config.toml", cfg), ("100644", "config.toml", cfg)]):
        gf_dup_s = raw_tree([("100644", "baseline.toml", base), *dup_pair])
        gf_dup_b = raw_tree([("100644", "baseline.toml", base), *dup_pair, *pad_items])
        for gf_d in (gf_dup_s, gf_dup_b):
            c_d = _mk_commit(repo, _mk_tree(repo, [("040000", "tree", gf_d, ".goodfence")]))
            with pytest.raises(prepush.Refusal, match="duplicate policy entry"):
                prepush._policies(git, {"d": c_d}, set(), {"origin"})

    # 3. Broken regular-mode entry pointing at a tree OID on an unrequired remote ref does not DoS pushes
    gf_bad_obj = raw_tree([("100644", "baseline.toml", sub_tree), ("100644", "config.toml", sub_tree)])
    c_bad_obj = _mk_commit(repo, _mk_tree(repo, [("040000", "tree", gf_bad_obj, ".goodfence")]))
    _git_out(repo, "update-ref", "refs/remotes/origin/broken-ref", c_bad_obj)
    found, invalid = prepush._policies(git, {"ok": c_target, "bad": c_bad_obj}, {c_target}, {"origin"})
    assert found == {c_target: prepush.Target("origin", "main")}
    assert invalid == set()
    assert prepush.run_hook_pre_push(["--head"], repo=repo) == 1

