"""S0 crossing contracts for the standalone dispatcher and bounded snapshots."""

from contextlib import contextmanager
from dataclasses import FrozenInstanceError
import inspect
import os
from pathlib import Path
import pickle
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest

from goodfence import cli, cli_full, config, config_values, git_io, git_records, sarif, source_io, terminal
from tests._kit import git_commit_all, git_init_and_commit, git_run

SRC = Path(__file__).resolve().parents[1] / "src"
OID = "a" * 40
LEASE_RULES = {
    "goodfence-lease-out-of-scope",
    "goodfence-lease-new-file-forbidden",
    "goodfence-lease-max-files-exceeded",
    "goodfence-lease-invalid",
}
CARGO_RULES = {
    "goodfence-lockfile-package-added",
    "goodfence-lockfile-version-changed",
    "goodfence-lockfile-source-changed",
    "goodfence-lockfile-checksum-changed",
    "goodfence-lockfile-dep-added",
    "goodfence-lockfile-unsupported-version",
    "goodfence-lockfile-missing",
    "goodfence-lockfile-malformed",
    "goodfence-lockfile-limit",
}


@pytest.mark.parametrize("module", ["cli", "git_records", "source_io", "config_values", "terminal"])
def test_isolated_import(module):
    program = f"""
import sys
sys.path.insert(0, {str(SRC)!r})
import goodfence.{module}
if {module!r} == 'config_values':
    from goodfence.config_values import matches_any_glob, _selectors
    assert matches_any_glob('a/b', _selectors({{'allow': ['a/**']}}, 'allow', 'lease'))
forbidden = {{'dataclasses', 'pathlib', 'concurrent.futures'}}
forbidden.update('goodfence.' + name for name in '''
    git_io cli_full cli_parser model config baseline policy policy_diff policy_changes policy_eval
    ratchet waivers layers agent.launch agent.safeio agent.hook cache_store impact sarif
    lockfile_config lockfile_cargo lockfile_snapshot
'''.split())
assert not forbidden.intersection(sys.modules), forbidden.intersection(sys.modules)
assert not any(key.startswith(('goodfence.langs', 'goodfence.review')) for key in sys.modules)
"""
    subprocess.run([sys.executable, "-I", "-B", "-c", program], check=True)


def test_standalone_activation(monkeypatch):
    from goodfence import lease, lease_git

    assert lease.LEASE_RULES == LEASE_RULES
    calls = []
    monkeypatch.setattr(lease_git, "run_lease_check", lambda argv: calls.append(argv) or 1)
    assert cli.main(["lease-check", "--lease", "./raw"]) == 1
    assert calls == [["--lease", "./raw"]]


def test_integrated_binding(tmp_path, monkeypatch):
    from goodfence import lease_git
    from goodfence.waivers import NON_WAIVABLE_RULES

    assert LEASE_RULES | CARGO_RULES <= NON_WAIVABLE_RULES
    events = []
    bound = SimpleNamespace(verify=lambda: events.append("verified"))

    @contextmanager
    def bind(repo, lease_path, *, output_path):
        events.append((lease_path, output_path))
        yield SimpleNamespace(output=bound, toplevel=None)
        events.append("closed")

    def emit(message, **options):
        assert options["output_path"] is bound
        events.append("report")
        return 2

    monkeypatch.setattr(lease_git, "open_lease_session", bind)
    monkeypatch.setattr(cli_full, "_emit_error", emit)
    args = ["check", "--lease", "./raw", "--output", "out//report", "--as-of", "invalid"]
    assert cli.main(args) == 2
    assert events == [("./raw", "out//report"), "verified", "report", "closed"]
    events.clear()
    assert cli.cmd_check(tmp_path / "absent", None, lease_path="lease", output_path="out") == 2
    assert events == [("lease", "out"), "verified", "report", "closed"]


def test_full_dispatch_contract(monkeypatch):
    assert cli.build_parser is cli_full.build_parser
    assert cli.DEFAULT_STOP_TIMEOUT_S == 20
    assert cli.cmd_check is cli_full.cmd_check
    assert inspect.signature(cli.cmd_check).parameters["lease_session"].default is None
    seen = []
    monkeypatch.setattr(cli, "_dispatch_hook", lambda args: seen.append(args.hook_cmd) or 7)
    assert cli.main(["hook", "stop"]) == 7
    assert seen == ["stop"]
    with pytest.raises(AttributeError):
        getattr(cli, "missing")


def test_lazy_cpp_types():
    for cls, args in ((config_values.CppLayerConfig, ((),)), (config_values.CppSearch, ("x", (), ()))):
        assert cls.__name__ == cls.__qualname__
        assert cls is getattr(config, cls.__name__) is getattr(config_values, cls.__name__)
        value = cls(*args)
        assert pickle.loads(pickle.dumps(value)) == value
        with pytest.raises(FrozenInstanceError):
            value.include_roots = ("other",)


def test_optional_selectors_and_rendering():
    parse = config_values._selectors
    assert parse({}, "except_from", "layer") == ()
    assert parse({}, "deny_globs", "lease", empty=True) == ()
    assert parse({"deny_globs": []}, "deny_globs", "lease", empty=True) == ()
    with pytest.raises(ValueError):
        parse({}, "allow_globs", "lease")
    for bad in ["../x", "/a", "a//b", "a/**b", "x\\y", "!x", "x[1]", "a/ b", "C:x", "a\u200b"]:
        with pytest.raises(ValueError):
            parse({"deny_globs": [bad]}, "deny_globs", "lease", empty=True)
    assert not config_values.matches_any_glob("src", ("src/**",))
    text = "a\n\t\x1b\u2028\u202e\udcff"
    assert terminal.safe_display_text(text) == sarif.safe_display_text(text) == r"a\n\t\x1b\u2028\u202e\xff"


@pytest.mark.parametrize("leaf", ["", ".", "..", "/tmp/..", "/"])
@pytest.mark.parametrize("follow", [False, True])
def test_invalid_leaf_before_normalization(tmp_path, leaf, follow):
    for path in (leaf, f"{tmp_path}/{leaf}"):
        with pytest.raises(source_io.UnsafePathError):
            source_io._path_handle(path, directory=False, follow_links=follow, allow_missing=True)


def test_directory_traversal_and_resolution_only(tmp_path):
    admin = tmp_path / "worktrees" / "linked"
    admin.mkdir(parents=True)
    resolved, fd = source_io._path_handle(admin / "../..", directory=True, follow_links=False)
    try:
        assert resolved == tmp_path
        assert os.path.samestat(os.fstat(fd), resolved.lstat())
    finally:
        os.close(fd)
    missing = tmp_path / "missing" / "name"
    with pytest.raises(FileNotFoundError):
        source_io._path_handle(missing, directory=False, follow_links=False)
    resolved, fd = source_io._path_handle(missing, directory=False, allow_missing=True)
    try:
        assert resolved == missing and not missing.parent.exists()
    finally:
        os.close(fd)


@pytest.mark.parametrize("directory", [True, False])
def test_replaced_parent(tmp_path, monkeypatch, directory):
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "name").touch()
    child = source_io._child_dir

    def replace(fd, name, **kwargs):
        opened = child(fd, name, **kwargs)
        if name == folder.name:
            folder.rename(tmp_path / "previous")
            folder.mkdir()
            (folder / "name").touch()
        return opened

    monkeypatch.setattr(source_io, "_child_dir", replace)
    with pytest.raises(source_io.UnsafePathError, match="changed"):
        source_io._path_handle(folder if directory else folder / "name", directory=directory, follow_links=False)


@contextmanager
def parent_fd(path):
    fd = os.open(path, source_io._DIR_FLAGS)
    try:
        yield fd
    finally:
        os.close(fd)


def test_trust_and_full_signature(tmp_path):
    leaf = tmp_path / "authority"
    leaf.write_bytes(b"abc")
    leaf.chmod(0o1666)
    assert not source_io._trusted(leaf.stat())
    assert source_io._trusted(SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o1777))
    leaf.chmod(0o664)
    assert source_io._trusted(leaf.stat())
    leaf.chmod(0o444)
    st = leaf.stat()
    expected = (
        st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
        st.st_size, st.st_mtime_ns, st.st_ctime_ns,
    )
    with parent_fd(tmp_path) as fd:
        assert source_io.read_external_at(fd, leaf.name, limit=3) == (b"abc", expected)
        with pytest.raises(source_io.UnsafePathError, match="oversize"):
            source_io.read_external_at(fd, leaf.name, limit=2)


@pytest.mark.parametrize("mode", [0o1666, 0o664, 0o602])
def test_external_permissions(tmp_path, mode):
    path = tmp_path / "leaf"
    path.touch()
    with parent_fd(tmp_path) as fd:
        path.chmod(mode)
        with pytest.raises(source_io.UnsafePathError, match="unsafe-file"):
            source_io.read_external_at(fd, "leaf", limit=10)
        path.chmod(0o600)
        tmp_path.chmod(0o770)
        with pytest.raises(source_io.UnsafePathError, match="unsafe-ancestor"):
            source_io.read_external_at(fd, "leaf", limit=10)


def test_external_refusal_before_open(tmp_path, monkeypatch):
    file = tmp_path / "file"
    file.touch()
    (tmp_path / "alias").hardlink_to(file)
    (tmp_path / "link").symlink_to(file)
    (tmp_path / "dir").mkdir()
    os.mkfifo(tmp_path / "pipe")
    with parent_fd(tmp_path) as fd:
        with monkeypatch.context() as patch:
            patch.setattr(os, "open", lambda *a, **kw: pytest.fail("unsafe leaf opened"))
            for name in ["file", "alias", "link", "dir", "pipe", ".", "..", "", "/etc", "dir/name"]:
                with pytest.raises(source_io.UnsafePathError):
                    source_io.read_external_at(fd, name, limit=100)


def altered_device(st):
    data = {key: getattr(st, key) for key in dir(st) if key.startswith("st_")}
    data["st_dev"] += 1
    return SimpleNamespace(**data)


@pytest.mark.parametrize("method,sequence", [("fstat", 1), ("fstat", 2), ("stat", 2)])
def test_external_changed_device(tmp_path, monkeypatch, method, sequence):
    leaf = tmp_path / "lease"
    leaf.write_bytes(b"x")
    real = getattr(os, method)
    calls = 0

    def changed(*args, **kwargs):
        nonlocal calls
        st = real(*args, **kwargs)
        if stat.S_ISREG(st.st_mode):
            calls += 1
            if calls == sequence:
                return altered_device(st)
        return st

    with parent_fd(tmp_path) as fd, monkeypatch.context() as patch:
        patch.setattr(os, method, changed)
        with pytest.raises(source_io.UnsafePathError, match="changed-during-read"):
            source_io.read_external_at(fd, leaf.name, limit=1)


def test_full_worktree_signature(tmp_path):
    path = tmp_path / "Cargo.lock"
    path.write_bytes(b"version = 4")
    st = path.stat()
    listed = st.st_dev, st.st_ino, st.st_mode
    options = dict(listed=listed, seen={}, limit_cause="bytes")
    read = source_io.read_layer_worktree_bytes
    signature = source_io.file_signature(st)
    assert read(tmp_path, path.name, 16, expected_signature=signature, **options) == path.read_bytes()
    for i in range(len(signature)):
        mismatch = list(signature)
        mismatch[i] += 1
        with pytest.raises(source_io.LayerInputReadError, match="changed-during-read") as error:
            read(tmp_path, path.name, 16, expected_signature=tuple(mismatch), **options)
        assert error.value.fatal


def test_comparison_projection():
    changes = git_records.decode_name_status(b"M\0a\0R090\0b\0c\0C100\0c\0d\0D\0e\0T\0f\0A\0g\0")
    assert changes[:3] == (("M", "a", "a"), ("R090", "b", "c"), ("C100", "c", "d"))
    staged = git_records.decode_name_status(b"A\0hidden\0")
    untracked = git_records.decode_untracked(b"a\0extra\0")
    comparison = git_records.Comparison(OID, None, changes, staged, untracked)
    assert git_records.structural_entries(comparison) == [*changes, ("A", "extra", "extra")]
    with pytest.raises(AttributeError):
        comparison.staged = ()


@pytest.mark.parametrize("status", [b"U", b"X", b"B", b"R", b"C", b"C101", b"R90", b"R-01", b"R00a", b"M1"])
def test_unsupported_status(status):
    with pytest.raises(git_records.GitRecordError):
        git_records.decode_name_status(status + b"\0a\0b\0")


@pytest.mark.parametrize("raw", [b"\0", b"M\0", b"M\0x", b"M\0x\0\0", b"R100\0x\0", b"C000\0x\0x\0"])
def test_invalid_diff_framing(raw):
    with pytest.raises(git_records.GitRecordError):
        git_records.decode_name_status(raw)


@pytest.mark.parametrize("path", [b"", b".", b"..", b"./x", b"../x", b"/a", b"b/", b"a//b", b"x/./y", b"x/../y"])
def test_git_component_validation(path):
    for decode, prefix in [
        (git_records.decode_name_status, b"A\0"),
        (git_records.decode_untracked, b""),
        (git_records.decode_tree, b"100644 blob " + OID.encode() + b"\t"),
    ]:
        with pytest.raises(git_records.GitRecordError):
            decode(prefix + path + b"\0")
    import struct
    for ver in (2, 3, 4):
        ent = b"\0" * 24 + struct.pack(">I", 0o100644) + b"\0" * 12 + b"\x01" * 20 + struct.pack(">H", min(len(path), 0xFFF))
        ent += (b"\0" + path + b"\0") if ver == 4 else (path + b"\0" * (8 - (len(ent) + len(path)) % 8))
        raw_idx = struct.pack(">4sII", b"DIRC", ver, 1) + ent + b"\x02" * 20
        with pytest.raises(git_records.GitRecordError):
            git_records.validate_git_index(raw_idx, oid_len=20)


@pytest.mark.parametrize("decode,raw", [
    (git_records.decode_name_status, b"T\0x\0"),
    (git_records.decode_untracked, b"x\0"),
    (git_records.decode_tree, b"100644 blob " + OID.encode() + b"\tx\0"),
])
def test_stream_limits(decode, raw, monkeypatch):
    assert not decode(b"")
    assert decode(raw, max_entries=1)
    for invalid in (raw[:-1], raw + b"\0", b"\0" + raw, raw + raw):
        with pytest.raises(git_records.GitRecordError):
            decode(invalid, max_entries=1)
    monkeypatch.setattr(git_records, "MAX_GIT_BYTES", len(raw) - 1)
    with pytest.raises(git_records.GitRecordError):
        decode(raw)


def test_lossless_pathnames():
    path = b" /A\t\n\\\xff "
    name, = git_records.decode_untracked(path + b"\0")
    assert name.encode("utf-8", "surrogateescape") == path
    assert git_records.decode_name_status(b"R000\0x\0" + path + b"\0") == (("R000", "x", name),)


@pytest.mark.parametrize("flags,ext_flags,ver", [
    (0x8000, None, 2), (0x1000, None, 2), (0x2000, None, 2), (0x3000, None, 2),
    (0x4000, 0x4000, 3), (0x4000, 0x4000, 4), (0x4000, 0x0001, 3), (0x4000, 0x0001, 4),
])
def test_index_rejects_unsupported_flags_and_extensions(flags, ext_flags, ver):
    import struct
    path = b"a.py"
    ent = b"\0" * 24 + struct.pack(">I", 0o100644) + b"\0" * 12 + b"\x01" * 20 + struct.pack(">H", flags | len(path))
    if ext_flags is not None:
        ent += struct.pack(">H", ext_flags)
    ent += (b"\0" + path + b"\0") if ver == 4 else (path + b"\0" * (8 - (len(ent) + len(path)) % 8))
    raw_idx = struct.pack(">4sII", b"DIRC", ver, 1) + ent + b"\x02" * 20
    with pytest.raises(git_records.GitRecordError, match="unsupported Git index entry"):
        git_records.validate_git_index(raw_idx, oid_len=20)
    # Extension allowlist: safe extension passes, unknown/link/sdir extensions fail closed.
    clean_ent = b"\0" * 24 + struct.pack(">I", 0o100644) + b"\0" * 12 + b"\x01" * 20 + struct.pack(">H", len(path)) + path
    clean_ent += b"\0" * (8 - len(clean_ent) % 8)
    base_idx = struct.pack(">4sII", b"DIRC", 2, 1) + clean_ent
    git_records.validate_git_index(base_idx + b"TREE\0\0\0\0" + b"\x02" * 20, oid_len=20)
    for bad_ext in (b"link", b"sdir", b"ZZZZ"):
        with pytest.raises(git_records.GitRecordError, match="unsupported Git index entry"):
            git_records.validate_git_index(base_idx + bad_ext + b"\0\0\0\0" + b"\x02" * 20, oid_len=20)
    assert not hasattr(git_records, "decode_index_listing")


@pytest.mark.parametrize("width", [40, 64])
def test_strict_tree_modes(width):
    oid = b"f" * width
    valid = b"040000 tree " + oid + b"\tDir\0"
    assert git_records.decode_tree(valid)[b"Dir"] == ("040000", "tree", oid.decode())
    for raw in [
        valid + valid, valid.replace(b"tree", b"blob"), valid.replace(b"040000", b"40000"),
        valid.replace(oid, oid[1:]), valid.replace(oid, oid.upper()), valid.replace(b"\t", b" "),
    ]:
        with pytest.raises(git_records.GitRecordError):
            git_records.decode_tree(raw)


@pytest.mark.parametrize("err", [b"warning: could not open directory dir\n", b"bad\n", b"warning: incomplete",
                                 b"warning: \0x\n", b"warning: \xff\n", b"warning: " + b"x" * 65536 + b"\n"])
def test_bad_enumeration_diagnostics(tmp_path, monkeypatch, err):
    monkeypatch.setattr(git_io, "run_git_bytes", lambda *a: (0, b"", err))
    assert git_io.git_diff_name_status_z(tmp_path, OID)[1]
    assert git_io.list_tree_entries_with_dirs_raw(tmp_path, OID)[1]


def test_literal_tree_and_recursive_evidence(tmp_path):
    base = git_init_and_commit(tmp_path, {"Dir/a": "file", "Dir/b": "b", "D*": "", "[x]": "x"})
    (tmp_path / "link").symlink_to("Dir")
    git_run(tmp_path, "update-index", "--add", "--cacheinfo", "160000", base, "sub")
    git_run(tmp_path, "add", "link")
    git_run(tmp_path, "commit", "-m", "links")
    with git_io.git_revision_snapshot():
        rev, error = git_io.resolve_commit(tmp_path, "HEAD")
        assert not error
        leaves, error = git_io.list_tree_entries_raw(tmp_path, rev)
        assert not error and b"Dir" not in leaves
        all_entries, error = git_io.list_tree_entries_with_dirs_raw(tmp_path, rev)
        assert not error and all_entries[b"Dir"][:2] == ("040000", "tree")
        assert git_io.list_tree_entries_raw(tmp_path, rev)[0] is leaves
        paths = ("Dir", "Dir/a", "dir", "link", "sub", "[x]", "D*", "missing")
        precise, error = git_io.ls_tree_literal(tmp_path, rev, paths)
        assert not error and precise == {k: v for k, v in all_entries.items() if k != b"Dir/b"}
        assert precise[b"link"][:2] == ("120000", "blob")
        assert precise[b"sub"][:2] == ("160000", "commit")
        assert git_io.ls_tree_literal(tmp_path, rev, ()) == ({}, None)
        assert git_io.ls_tree_literal(tmp_path, rev, ("../bad",))[1]
    (tmp_path / ":x").write_text("x")
    git_run(tmp_path, "add", "-A")
    invalid = git_run(tmp_path, "write-tree").stdout.strip()
    for listing in (git_io.list_tree_entries_raw, git_io.list_tree_entries_with_dirs_raw):
        entries, error = listing(tmp_path, invalid)
        assert not entries and "nonportable Git path" in error


def test_bounded_unique_blobs(tmp_path, monkeypatch):
    rev = git_init_and_commit(tmp_path, {"a": "123", "b": "ab"})
    entries, _ = git_io.list_tree_entries_raw(tmp_path, rev)
    a, b = (entries[key][2] for key in (b"a", b"b"))
    read = git_io.read_blobs_batch
    assert read(tmp_path, [a, b, a], max_bytes=3, max_total_bytes=5) == ({a: b"123", b: b"ab"}, None)
    real = git_io._git

    def metadata_only(root, args, **kwargs):
        assert args == ["cat-file", "--batch-check"]
        return real(root, args, **kwargs)

    monkeypatch.setattr(git_io, "_git", metadata_only)
    assert read(tmp_path, [a], max_bytes=2)[1]
    assert read(tmp_path, [a, b], max_total_bytes=4)[1]
    assert read(tmp_path, [a, rev])[1]
    monkeypatch.setattr(git_io, "_MAX_SOURCE", 1)
    assert read(tmp_path, [a], max_bytes=100, max_total_bytes=100)[1]


@pytest.mark.parametrize("body", [b"", b"xy", b"x\n", b"xy\nextra", b"xy\0"])
def test_exact_batch_framing(tmp_path, monkeypatch, body):
    def batch(repo, args, **kwargs):
        header = f"{OID} blob 2\n".encode()
        return 0, header + (body if "--batch" in args else b""), b""

    monkeypatch.setattr(git_io, "_git", batch)
    blobs, err = git_io.read_blobs_batch(tmp_path, [OID])
    assert err and not blobs


def test_exclusions_precede_patch_and_source_reads(tmp_path, monkeypatch):
    base = git_init_and_commit(tmp_path, {"Cargo.lock": "old", "note": "old"})
    (tmp_path / "Cargo.lock").write_text("new")
    (tmp_path / "note").write_text("changed\n")
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested/Cargo.lock").write_text("untracked")
    excluded = frozenset({"Cargo.lock", "nested/Cargo.lock"})
    real = git_io.run_git_bytes

    def observe(repo, args, **kwargs):
        if "--unified=0" in args:
            assert args[args.index("--") + 1:] == [f":(top,literal,exclude){p}" for p in sorted(excluded)]
        return real(repo, args, **kwargs)

    monkeypatch.setattr(git_io, "run_git_bytes", observe)
    monkeypatch.setattr(git_io, "_read_source", lambda *a: pytest.fail("excluded source read"))
    for tree in [None, "HEAD"]:
        if tree:
            git_commit_all(tmp_path, "candidate")
        added, error = git_io.git_added_lines_by_file(tmp_path, base, head_tree=tree, exclude_paths=excluded)
        assert not error and added == {"note": [(1, "changed")]}
        changes, error = git_io.git_diff_name_status_z(tmp_path, base, tree)
        assert not error and {p for _, _, p in changes} == excluded | {"note"}


def test_literal_argument_budget_and_exact_membership(tmp_path, monkeypatch):
    calls = []

    def lookup(repo, args):
        calls.append(args[args.index("--") + 1:])
        return 0, b"", b""

    monkeypatch.setattr(git_io, "run_git_bytes", lookup)
    monkeypatch.setattr(git_records, "MAX_GIT_ARG_BYTES", 4)
    assert git_io.ls_tree_literal(tmp_path, OID, ("a", "b", "c")) == ({}, None)
    assert calls == [["a", "b"], ["c"]]
    assert git_io.ls_tree_literal(tmp_path, OID, ("long",))[1]
    unexpected = b"100644 blob " + OID.encode() + b"\tab\0"
    monkeypatch.setattr(git_io, "run_git_bytes", lambda *a: (0, unexpected, b""))
    assert git_io.ls_tree_literal(tmp_path, OID, ("a",))[1]


def test_combined_record_limit_precedes_deduplication(tmp_path, monkeypatch):
    def query(repo, args):
        return 0, b"M\0a\0" if args[0] == "diff" else b"a\0a\0", b""

    monkeypatch.setattr(git_io, "_MAX_ENTRIES", 2)
    monkeypatch.setattr(git_io, "run_git_bytes", query)
    entries, error = git_io.git_diff_name_status_z(tmp_path, OID)
    assert not entries and error


def test_readable_root_owned_authority(tmp_path, monkeypatch):
    leaf = tmp_path / "authority"
    leaf.write_bytes(b"trusted")
    leaf.chmod(0o444)

    def as_root(real):
        def wrapper(*args, **kwargs):
            st = real(*args, **kwargs)
            if not stat.S_ISREG(st.st_mode):
                return st
            data = {key: getattr(st, key) for key in dir(st) if key.startswith("st_")}
            data["st_uid"] = 0
            return SimpleNamespace(**data)
        return wrapper

    with parent_fd(tmp_path) as fd, monkeypatch.context() as patch:
        patch.setattr(os, "stat", as_root(os.stat))
        patch.setattr(os, "fstat", as_root(os.fstat))
        data, signature = source_io.read_external_at(fd, leaf.name, limit=7)
    assert data == b"trusted" and signature[3] == 0


@pytest.mark.parametrize("phase", ["descriptor", "pathname"])
def test_post_read_worktree_signature(tmp_path, monkeypatch, phase):
    path = tmp_path / "Cargo.lock"
    path.write_bytes(b"body")
    st = path.stat()
    signature = source_io.file_signature(st)
    original = source_io.file_signature
    calls = 0

    def mutate(current):
        nonlocal calls
        calls += 1
        if calls == (2 if phase == "descriptor" else 3):
            return original(altered_device(current))
        return original(current)

    monkeypatch.setattr(source_io, "file_signature", mutate)
    with pytest.raises(source_io.LayerInputReadError, match="changed-during-read"):
        source_io.read_layer_worktree_bytes(
            tmp_path, path.name, 4, listed=signature[:3], seen={}, limit_cause="bytes",
            expected_signature=signature,
        )


def test_cargo_rules():
    from goodfence.lockfile_cargo import CARGO_RULES as active_rules

    assert active_rules == CARGO_RULES


def test_decode_raw_numstat_exact_parity():
    oid_a, oid_b, zero = b"a" * 40, b"b" * 40, b"0" * 40
    # Touch-only M (same mode, absent from numstat) is dropped; content edit, mode change, binary,
    # rename, copy, typechange, gitlink, and tab/newline/colon filenames are all preserved.
    raw = (
        b":100644 100644 " + oid_a + b" " + zero + b" M\0touch_only.py\0"
        b":100644 100644 " + oid_a + b" " + zero + b" M\0edited.py\0"
        b":100644 100755 " + oid_a + b" " + zero + b" M\0chmod_only.sh\0"
        b":100644 100644 " + oid_a + b" " + zero + b" M\0bin.dat\0"
        b":160000 160000 " + oid_a + b" " + oid_b + b" M\0submod\0"
        b":100644 120000 " + oid_a + b" " + zero + b" T\0became_link\0"
        b":100644 100644 " + oid_a + b" " + oid_b + b" R100\0old\tname.py\0new:name\n2.py\0"
        b":100644 100644 " + oid_a + b" " + oid_b + b" C095\0src.py\0copy.py\0"
        b":000000 100644 " + zero + b" " + oid_b + b" A\0added.py\0"
        b":100644 000000 " + oid_a + b" " + zero + b" D\0deleted.py\0"
        b"1\t0\tedited.py\0"
        b"-\t-\tbin.dat\0"
        b"0\t0\t\0old\tname.py\0new:name\n2.py\0"
        b"2\t1\t\0src.py\0copy.py\0"
        b"1\t0\tadded.py\0"
        b"0\t1\tdeleted.py\0"
    )
    assert git_records.decode_raw_numstat(raw) == (
        ("M", "edited.py", "edited.py"),
        ("M", "chmod_only.sh", "chmod_only.sh"),
        ("M", "bin.dat", "bin.dat"),
        ("M", "submod", "submod"),
        ("T", "became_link", "became_link"),
        ("R100", "old\tname.py", "new:name\n2.py"),
        ("C095", "src.py", "copy.py"),
        ("A", "added.py", "added.py"),
        ("D", "deleted.py", "deleted.py"),
    )
    assert git_records.decode_raw_numstat(b"") == ()
    for bad in [
        b":100644 100644 " + oid_a + b" " + zero + b" U\0conflict.py\0",
        b":100644 100644 " + oid_a + b" " + zero + b" M\0no_nul",
        b":100666 100644 " + oid_a + b" " + zero + b" M\0bad_mode.py\0",
        b"1\t0\tunmatched.py",
    ]:
        with pytest.raises(git_records.GitRecordError):
            git_records.decode_raw_numstat(bad)


def test_validate_git_index_live_and_synthetic(tmp_path):
    # v2, v3 (intent-to-add), v4 (prefix-compressed), and sha256 repos must validate cleanly.
    for ver in (2, 3, 4):
        repo = tmp_path / f"v{ver}"
        git_init_and_commit(repo, {"dir/a.py": "a\n", "dir/b.py": "b\n"})
        if ver == 3:
            (repo / "dir/new_ita.py").write_text("x\n", encoding="utf-8")
            git_run(repo, "add", "-N", "dir/new_ita.py")
        elif ver == 4:
            git_run(repo, "update-index", "--index-version", "4")
        raw = (repo / ".git/index").read_bytes()
        git_records.validate_git_index(raw, oid_len=20)
    sha256_repo = tmp_path / "sha256"
    sha256_repo.mkdir()
    git_run(sha256_repo, "init", "-q", "--object-format=sha256")
    git_run(sha256_repo, "config", "user.email", "t@example.com")
    git_run(sha256_repo, "config", "user.name", "Test")
    (sha256_repo / "a.txt").write_text("x\n", encoding="utf-8")
    git_run(sha256_repo, "add", "a.txt")
    git_run(sha256_repo, "commit", "-qm", "init")
    git_records.validate_git_index((sha256_repo / ".git/index").read_bytes(), oid_len=32)

    # Unsupported index features fail closed with "unsupported Git index entry".
    for flag in ("--assume-unchanged", "--skip-worktree"):
        bad_repo = tmp_path / flag.strip("-")
        git_init_and_commit(bad_repo, {"a.py": "x\n"})
        git_run(bad_repo, "update-index", flag, "a.py")
        with pytest.raises(git_records.GitRecordError, match="unsupported Git index entry"):
            git_records.validate_git_index((bad_repo / ".git/index").read_bytes(), oid_len=20)
    split_repo = tmp_path / "split"
    git_init_and_commit(split_repo, {"a.py": "x\n"})
    git_run(split_repo, "update-index", "--split-index")
    with pytest.raises(git_records.GitRecordError, match="unsupported Git index entry"):
        git_records.validate_git_index((split_repo / ".git/index").read_bytes(), oid_len=20)
    for bad in [b"", b"NOPE" + b"\0" * 30, b"DIRC\0\0\0\x05\0\0\0\0" + b"\0" * 20]:
        with pytest.raises(git_records.GitRecordError):
            git_records.validate_git_index(bad, oid_len=20)


def test_jstr_matches_json_dumps():
    import json
    from goodfence.lease import _jstr

    for cp in range(256):
        ch = chr(cp)
        assert _jstr(ch) == json.dumps(ch, ensure_ascii=True)
    for sample in ("", "plain/path.py", 'a"b\\c', "café", "日本語", "🚀", "\udc80"):
        assert _jstr(sample) == json.dumps(sample, ensure_ascii=True)
