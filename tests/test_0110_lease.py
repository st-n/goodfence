"""Unit tests for task-scope lease schema, custody, output bindings, and evaluation (S1)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import pytest

from goodfence.git_records import Comparison, MAX_GIT_ENTRIES
from goodfence.lease import (
    INVALID_REASONS, LEASE_RULES, MAX_LEASE_BYTES, MAX_LEASE_SELECTOR_BYTES, MAX_LEASE_SELECTORS,
    Lease, LeaseInputError, check_not_in_boundaries, classify_base, evaluate_lease,
    invalid_lease_issue, invalid_lease_result, lease_endpoints, lease_new_candidates,
    open_external_parent, open_leased_output, parse_external_path, parse_lease,
    read_external_lease, serialize_lease_path, verify_external_ancestors, verify_external_leaf,
)
from goodfence.source_io import _identity

_OID40 = "a" * 40
_OID64 = "b" * 64


def _private_dir(base: Path, name: str = "ext") -> Path:
    d = base / name
    d.mkdir(mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def _write_lease(directory: Path, text: str | bytes, name: str = "lease.toml", mode: int = 0o600) -> Path:
    p = directory / name
    p.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
    os.chmod(p, mode)
    return p


def _fake_stat(real: os.stat_result, *, uid: int | None = None, mode: int | None = None) -> os.stat_result:
    vals = list(real)
    if mode is not None:
        vals[stat.ST_MODE] = mode
    if uid is not None:
        vals[stat.ST_UID] = uid
    return os.stat_result(vals)


def test_l01_l11_minimal_and_full_valid_leases() -> None:
    """L01, L11: Minimal lease defaults, full lease fields, uppercase OID normalization, empty deny_globs."""
    minimal = parse_lease(f'schema = 1\nbase = "{_OID40.upper()}"\nallow_globs = ["src/**"]\n'.encode())
    assert minimal == Lease(_OID40, ("src/**",), (), None, False)

    full = parse_lease(
        f'schema = 1\nbase = "{_OID64.upper()}"\nallow_globs = ["src/**", "tests/*.py"]\n'
        'deny_globs = []\nmax_touched_files = 5\nforbid_new_files = true\n'.encode()
    )
    assert full == Lease(_OID64, ("src/**", "tests/*.py"), (), 5, True)
    assert LEASE_RULES == frozenset({
        "goodfence-lease-out-of-scope",
        "goodfence-lease-new-file-forbidden",
        "goodfence-lease-max-files-exceeded",
        "goodfence-lease-invalid",
    })


@pytest.mark.parametrize(
    ("raw", "expected_reason"),
    [
        # L02: missing/wrong/bool schema
        (b'base = "HEAD"\nallow_globs = ["a.py"]\n', "invalid-schema"),
        (b'schema = 2\nbase = "HEAD"\nallow_globs = ["a.py"]\n', "invalid-schema"),
        (b'schema = true\nbase = "HEAD"\nallow_globs = ["a.py"]\n', "invalid-schema"),
        (b'schema = "1"\nbase = "HEAD"\nallow_globs = ["a.py"]\n', "invalid-schema"),
        (b'schema = 1.0\nbase = "HEAD"\nallow_globs = ["a.py"]\n', "invalid-schema"),
        # L03: missing/empty allow_globs
        (b'schema = 1\nbase = "HEAD"\n', "invalid-value"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = []\n', "invalid-value"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = "src/**"\n', "invalid-value"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = [123]\n', "invalid-value"),
        # L04: unknown keys and extra tables
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\nextra = 1\n', "unknown-key"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\n[extra]\nx = 1\n', "unknown-key"),
        # L05: invalid UTF-8, malformed TOML, deep nesting
        (b"\xff\xfe\x00", "invalid-utf8"),
        (b'schema = 1\nbase = "HEAD\n', "invalid-toml"),
        (b'schema = 1\nx = [[[[[[[[[1]]]]]]]]]\n', "invalid-toml"),
        # L06: duplicate key and duplicate selector
        (b'schema = 1\nschema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\n', "invalid-toml"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py", "a.py"]\n', "invalid-selector"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\ndeny_globs = ["b.py", "b.py"]\n', "invalid-selector"),
        # L07/L08: bad glob selectors
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["../escape"]\n', "invalid-selector"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["/abs/path"]\n', "invalid-selector"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a\\\\b"]\n', "invalid-selector"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a/**b"]\n', "invalid-selector"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["!src/**"]\n', "invalid-selector"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["src/[a-z].py"]\n', "invalid-selector"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["src//a.py"]\n', "invalid-selector"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["src/./a.py"]\n', "invalid-selector"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["src/a\\nb.py"]\n', "invalid-selector"),
        # L09: invalid max_touched_files
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\nmax_touched_files = 0\n', "invalid-value"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\nmax_touched_files = -3\n', "invalid-value"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\nmax_touched_files = true\n', "invalid-value"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\nmax_touched_files = 1.5\n', "invalid-value"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\nmax_touched_files = "2"\n', "invalid-value"),
        # L10: invalid forbid_new_files
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\nforbid_new_files = "true"\n', "invalid-value"),
        (b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\nforbid_new_files = 1\n', "invalid-value"),
    ],
)
def test_l02_l10_invalid_lease_schemas(raw: bytes, expected_reason: str) -> None:
    with pytest.raises(LeaseInputError) as exc:
        parse_lease(raw)
    assert exc.value.reason == expected_reason


def test_l05_l08_bounds_and_quote_comment_nesting() -> None:
    """L05, L08: Quote/comment brackets do not trip nesting; selector/byte limits enforced."""
    ok_raw = (
        '# [[[[[[[[[[[[[[[\nschema = 1\nbase = "HEAD"\n'
        'allow_globs = ["src/*.py"] # {{{{{{{{{{{{\n'
    ).encode("utf-8")
    assert parse_lease(ok_raw).base == "HEAD"

    with pytest.raises(LeaseInputError) as over_bytes:
        parse_lease(b" " * (MAX_LEASE_BYTES + 1))
    assert over_bytes.value.reason == "oversize"

    too_many = ", ".join(f'"f{i}.py"' for i in range(MAX_LEASE_SELECTORS + 1))
    with pytest.raises(LeaseInputError) as over_sel:
        parse_lease(f'schema = 1\nbase = "HEAD"\nallow_globs = [{too_many}]\n'.encode())
    assert over_sel.value.reason == "invalid-value"

    long_sel = "a" * (MAX_LEASE_SELECTOR_BYTES + 1)
    with pytest.raises(LeaseInputError) as over_len:
        parse_lease(f'schema = 1\nbase = "HEAD"\nallow_globs = ["{long_sel}"]\n'.encode())
    assert over_len.value.reason == "invalid-selector"


def test_classify_base_variants() -> None:
    """L48: Full OIDs, HEAD, qualified refs, short names accepted; expressions and bad hex rejected."""
    assert classify_base(_OID40.upper()) == ("oid", _OID40)
    assert classify_base(_OID64.upper()) == ("oid", _OID64)
    assert classify_base("HEAD") == ("head", "HEAD")
    assert classify_base("refs/heads/main") == ("qualified", "refs/heads/main")
    assert classify_base("origin/main") == ("short", "origin/main")
    for bad in (
        "", " HEAD", "HEAD ", "-main", "/main", "main/", "a//b", "a..b", "HEAD~1", "HEAD^",
        "HEAD@{0}", "a:b", "@", "refs/", "deadbeef", "a" * 39, "a" * 41, "main\x00", "a" * 1025,
    ):
        with pytest.raises(LeaseInputError) as exc:
            classify_base(bad)
        assert exc.value.reason == "invalid-base", bad


def test_l15_l19_l61_l66_external_lease_custody(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """L15-L19, L61-L66: Path syntax, symlinks, FIFO, hardlink, sticky/group-writable, root 0444, changed-during-read."""
    ext = _private_dir(tmp_path)
    # L61: relative without traversal expands via getcwd; .., ., //, trailing slash refused before normalization
    rel_canon, _, rel_leaf = parse_external_path("rel/lease.toml")
    assert rel_canon == f"{os.getcwd().rstrip('/')}/rel/lease.toml" and rel_leaf == "lease.toml"
    for bad, expected in (
        ("./lease.toml", "unsafe-ancestor"),
        (str(ext / ".." / "lease.toml"), "unsafe-ancestor"),
        (f"{ext}/.", "unsafe-file"),
        (f"{ext}/..", "unsafe-file"),
        (f"{ext}//a", "unsafe-ancestor"),
        (f"{ext}/", "unsafe-file"),
    ):
        with pytest.raises(LeaseInputError) as exc:
            parse_external_path(bad)
        assert exc.value.reason == expected, bad

    # L19: missing parent or leaf
    with pytest.raises(LeaseInputError) as miss_parent:
        _, ancs, _ = parse_external_path(str(ext / "nope" / "lease.toml"))
        open_external_parent(ancs)
    assert miss_parent.value.reason == "missing"

    _, ancs, leaf = parse_external_path(str(ext / "absent.toml"))
    pfd, _ = open_external_parent(ancs)
    try:
        with pytest.raises(LeaseInputError) as miss_leaf:
            read_external_lease(pfd, leaf)
        assert miss_leaf.value.reason == "missing"
    finally:
        os.close(pfd)

    # L15: symlink leaf & symlink parent
    real_lease = _write_lease(ext, 'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\n')
    sym_leaf = ext / "sym.toml"
    sym_leaf.symlink_to(real_lease)
    pfd, _ = open_external_parent(parse_external_path(str(sym_leaf))[1])
    try:
        with pytest.raises(LeaseInputError) as sym_err:
            read_external_lease(pfd, "sym.toml")
        assert sym_err.value.reason == "symlink"
    finally:
        os.close(pfd)

    sym_dir = tmp_path / "symdir"
    sym_dir.symlink_to(ext)
    with pytest.raises(LeaseInputError) as sym_anc:
        open_external_parent(parse_external_path(str(sym_dir / "lease.toml"))[1])
    assert sym_anc.value.reason == "symlink"

    # L66: symlinked system prefix (use /var/run if symlink on this host, plus explicit symlinked prefix chain)
    sys_sym = tmp_path / "sys_prefix_link"
    sys_sym.symlink_to(ext)
    sub = ext / "nested"
    sub.mkdir(mode=0o700)
    with pytest.raises(LeaseInputError) as sys_err:
        open_external_parent(parse_external_path(str(sys_sym / "nested" / "lease.toml"))[1])
    assert sys_err.value.reason == "symlink"

    # L16: FIFO rejected before open, directory leaf rejected, hardlink rejected
    fifo = ext / "pipe.toml"
    os.mkfifo(fifo, 0o600)
    pfd, _ = open_external_parent(parse_external_path(str(fifo))[1])
    try:
        with pytest.raises(LeaseInputError) as fifo_err:
            read_external_lease(pfd, "pipe.toml")
        assert fifo_err.value.reason == "unsafe-file"

        with pytest.raises(LeaseInputError) as dir_err:
            read_external_lease(pfd, "nested")
        assert dir_err.value.reason == "unsafe-file"

        hl_a = _write_lease(ext, "x", "hl_a.toml")
        os.link(hl_a, ext / "hl_b.toml")
        with pytest.raises(LeaseInputError) as hl_err:
            read_external_lease(pfd, "hl_a.toml")
        assert hl_err.value.reason == "unsafe-file"

        # L63: group-writable 0664 leaf
        gw = _write_lease(ext, "x", "gw.toml", mode=0o664)
        with pytest.raises(LeaseInputError) as gw_err:
            read_external_lease(pfd, gw.name)
        assert gw_err.value.reason == "unsafe-file"

        # L62: sticky 01666 regular file
        sticky = _write_lease(ext, "x", "sticky.toml", mode=0o600)
        os.chmod(sticky, 0o1666)
        with pytest.raises(LeaseInputError) as st_err:
            read_external_lease(pfd, sticky.name)
        assert st_err.value.reason == "unsafe-file"
        os.chmod(sticky, 0o600)

        # L18: oversize file on disk
        big = _write_lease(ext, b"x" * (MAX_LEASE_BYTES + 1), "big.toml")
        with pytest.raises(LeaseInputError) as big_err:
            read_external_lease(pfd, big.name)
        assert big_err.value.reason == "oversize"

        # L64: readable root-owned 0444 lease accepted
        ro = _write_lease(ext, b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\n', "root_ro.toml", mode=0o444)
        real_stat, real_fstat = os.stat, os.fstat

        def _stat_root(path, *a, **kw):
            st = real_stat(path, *a, **kw)
            return _fake_stat(st, uid=0, mode=(st.st_mode & ~0o7777) | 0o444) if path == ro.name else st

        def _fstat_root(fd):
            st = real_fstat(fd)
            return _fake_stat(st, uid=0, mode=(st.st_mode & ~0o7777) | 0o444) if stat.S_ISREG(st.st_mode) else st

        with monkeypatch.context() as mp:
            mp.setattr(os, "stat", _stat_root)
            mp.setattr(os, "fstat", _fstat_root)
            raw_root, sig_root = read_external_lease(pfd, ro.name)
            assert b"schema = 1" in raw_root and sig_root[0] == real_stat(ro).st_dev
        os.chmod(ro, 0o600)

        # L17: changed-during-read detected
        mut = _write_lease(ext, b'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\n', "mut.toml")
        real_read = os.read
        swapped = {"done": False}

        def _mutating_read(fd: int, n: int) -> bytes:
            data = real_read(fd, n)
            if not swapped["done"]:
                swapped["done"] = True
                tmp_new = ext / "mut.new"
                tmp_new.write_bytes(b'schema = 1\nbase = "HEAD"\nallow_globs = ["b.py"]\n')
                os.chmod(tmp_new, 0o600)
                os.replace(tmp_new, mut)
            return data

        with monkeypatch.context() as mp:
            mp.setattr(os, "read", _mutating_read)
            with pytest.raises(LeaseInputError) as chg_err:
                read_external_lease(pfd, mut.name)
            assert chg_err.value.reason == "changed-during-read"
    finally:
        os.close(pfd)

    # L65: group-writable immediate parent
    bad_parent = tmp_path / "gw_parent"
    bad_parent.mkdir(mode=0o770)
    os.chmod(bad_parent, 0o770)
    try:
        with pytest.raises(LeaseInputError) as gwp_err:
            open_external_parent(parse_external_path(str(bad_parent / "lease.toml"))[1])
        assert gwp_err.value.reason == "unsafe-ancestor"
    finally:
        os.chmod(bad_parent, 0o700)


def test_l20_l72_leased_output_custody_and_atomic_publish(tmp_path: Path) -> None:
    """L20, L72: Output aliases, containment, missing parent, mode preservation, post-preflight swap/creation."""
    ext = _private_dir(tmp_path, "out_ext")
    repo_dir = _private_dir(tmp_path, "fake_repo")
    lease_p = _write_lease(ext, 'schema = 1\nbase = "HEAD"\nallow_globs = ["a.py"]\n')
    canon_l, ancs_l, leaf_l = parse_external_path(str(lease_p))
    lfd, trail_l = open_external_parent(ancs_l)
    try:
        _, lsig = read_external_lease(lfd, leaf_l)
        lref = (_identity(os.fstat(lfd)), leaf_l, (lsig[0], lsig[1]))
        repo_id = _identity(os.stat(repo_dir))

        # Verify boundary rejection by both path and directory identity
        with pytest.raises(LeaseInputError) as in_repo:
            check_not_in_boundaries(canon_l, trail_l, (lsig[0], lsig[1]), (str(ext),), frozenset())
        assert in_repo.value.reason == "in-repository"

        host_bounds = ((str(repo_dir),), frozenset({repo_id}))
        open_out = lambda path: open_leased_output(
            str(path), forbidden_paths=host_bounds[0], forbidden_ids=host_bounds[1],
            lease_ref=lref, check_host=lambda: host_bounds,
        )

        # L20: output aliases lease (same parent + name)
        with pytest.raises(LeaseInputError) as alias_err:
            open_out(lease_p)
        assert alias_err.value.reason == "unsafe-file"

        # Output inside forbidden repo boundary
        with pytest.raises(LeaseInputError) as repo_out:
            open_out(repo_dir / "out.json")
        assert repo_out.value.reason == "in-repository"

        # Missing parent never created
        missing_parent = ext / "missing_dir" / "out.json"
        with pytest.raises(LeaseInputError) as mp_err:
            open_out(missing_parent)
        assert mp_err.value.reason == "missing" and not (ext / "missing_dir").exists()

        # Absent output binds mode 0600 and passes verify; existing safe 0640 preserves mode
        fresh_out = ext / "fresh.json"
        out = open_out(fresh_out)
        try:
            assert out.mode == 0o600 and out.name == "fresh.json" and out.parent_fd >= 0
            out.verify()
        finally:
            out.close()

        existing_out = _write_lease(ext, "old", "existing.json", mode=0o640)
        out2 = open_out(existing_out)
        try:
            assert out2.mode == 0o640
            out2.verify()
        finally:
            out2.close()

        # L72a: existing output swapped after preflight -> verify refuses publication
        swap_out = _write_lease(ext, "orig", "swap.json", mode=0o600)
        out3 = open_out(swap_out)
        try:
            rep = _write_lease(ext, "attacker", "rep.tmp", mode=0o600)
            os.replace(rep, swap_out)
            with pytest.raises(LeaseInputError) as swap_err:
                out3.verify()
            assert swap_err.value.reason == "changed-during-read"
        finally:
            out3.close()
        assert swap_out.read_bytes() == b"attacker"

        # L72b: absent output created after preflight -> verify refuses publication
        race_out = ext / "race.json"
        out4 = open_out(race_out)
        try:
            _write_lease(ext, "raced", "race.json", mode=0o600)
            with pytest.raises(LeaseInputError) as race_err:
                out4.verify()
            assert race_err.value.reason == "changed-during-read"
        finally:
            out4.close()

        # Verify ancestor/leaf recheck catches lease swap
        verify_external_ancestors(lfd, trail_l)
        verify_external_leaf(lfd, leaf_l, lsig)
        _write_lease(ext, "mutated", "lease.tmp", mode=0o600)
        os.replace(ext / "lease.tmp", lease_p)
        with pytest.raises(LeaseInputError) as swapped_lease:
            verify_external_leaf(lfd, leaf_l, lsig)
        assert swapped_lease.value.reason == "changed-during-read"
    finally:
        os.close(lfd)


def test_l21_l30_l36_l40_l89_evaluation_semantics() -> None:
    """L21-L30, L36-L40, L89: Endpoints, rename/copy, new files, dedup, cap, deny precedence, unusual bytes."""
    # `src/**` must not match leaf `src`
    comp_leaf = Comparison(_OID40, None, (("M", "src", "src"),), (), frozenset())
    res_leaf = evaluate_lease(Lease(_OID40, ("src/**",), (), None, False), comp_leaf, frozenset())
    assert [i.rule for i in res_leaf.issues] == ["goodfence-lease-out-of-scope"]
    assert res_leaf.issues[0].actual == "outside allow_globs"

    # L23-L27: Rename & copy evaluate both endpoints; L36: repeated paths counted once
    entries = (
        ("R095", "src/old.py", "other/new.py"),
        ("C100", "secret/src.py", "src/copied.py"),
        ("M", "src/old.py", "src/old.py"),
        ("T", "src/link", "src/link"),
    )
    assert lease_endpoints(entries) == frozenset({"src/old.py", "other/new.py", "secret/src.py", "src/copied.py", "src/link"})
    comp = Comparison(_OID40, None, entries, (("A", "src/staged.py", "src/staged.py"),), frozenset({"src/copied.py", "src/u.py"}))
    assert lease_new_candidates(comp) == frozenset({"other/new.py", "src/copied.py", "src/staged.py", "src/u.py"})

    lease = Lease(_OID40, ("src/**",), ("src/link",), max_touched_files=6, forbid_new_files=True)
    res = evaluate_lease(lease, comp, base_present=frozenset({"src/copied.py"}))
    assert res.base == _OID40 and res.touched_files == 7
    got = [(i.rule, i.file, i.actual) for i in res.issues]
    assert got == [
        ("goodfence-lease-out-of-scope", "other/new.py", "outside allow_globs"),
        ("goodfence-lease-new-file-forbidden", "other/new.py", "new file"),
        ("goodfence-lease-out-of-scope", "secret/src.py", "outside allow_globs"),
        # src/copied.py is in base_present -> NOT new-file-forbidden!
        ("goodfence-lease-out-of-scope", "src/link", "explicitly denied"),
        ("goodfence-lease-new-file-forbidden", "src/staged.py", "new file"),
        ("goodfence-lease-new-file-forbidden", "src/u.py", "new file"),
        ("goodfence-lease-max-files-exceeded", ".", "7 touched files"),
    ]
    # Exact cap boundary (L37) passes when touched == max_touched_files
    res_eq = evaluate_lease(Lease(_OID40, ("**",), (), max_touched_files=7, forbid_new_files=False), comp, frozenset())
    assert res_eq.issues == () and res_eq.touched_files == 7

    # L40 / L89: Non-UTF-8 surrogateescape path vs literal escape-like path -> distinct reversible identities
    bad_utf8 = "a/\udcff.py"
    ser_bad = serialize_lease_path(bad_utf8)
    assert ser_bad == "./@bytes/612fff2e7079"
    assert serialize_lease_path(ser_bad) == ser_bad
    comp_bytes = Comparison(_OID40, None, (("M", bad_utf8, bad_utf8), ("M", ser_bad, ser_bad)), (), frozenset())
    res_bytes = evaluate_lease(Lease(_OID40, ("only/**",), (), None, False), comp_bytes, frozenset())
    assert len(res_bytes.issues) == 2
    anchors = {i.anchor for i in res_bytes.issues}
    assert len(anchors) == 2
    for iss in res_bytes.issues:
        parsed = json.loads(iss.anchor)
        assert parsed[:2] == ["lease/1", "scope"]
        iss.anchor.encode("ascii")

    # Combined records limit
    many = tuple(("M", f"f{i}", f"f{i}") for i in range(MAX_GIT_ENTRIES + 1))
    over = Comparison(_OID40, None, many, (), frozenset())
    with pytest.raises(LeaseInputError) as lim_err:
        evaluate_lease(Lease(_OID40, ("**",), (), None, False), over, frozenset())
    assert lim_err.value.reason == "git-limit"

    # Invalid issue helpers reject unknown reasons
    for reason in INVALID_REASONS:
        iss = invalid_lease_issue(reason)
        assert iss.rule == "goodfence-lease-invalid" and iss.actual == reason
        assert json.loads(iss.anchor) == ["lease/1", "invalid", reason]
    assert invalid_lease_result("missing").base is None
    with pytest.raises(ValueError):
        invalid_lease_issue("not-a-reason")
