"""Corruption and unsafe or unavailable storage must degrade to a miss."""

from dataclasses import replace
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import struct

import pytest

from goodfence import cache_ir as ir, cache_store as storage
from goodfence.blob_facts import blob_cache_scope, get_or_extract_blob_facts
from tests._kit import git_init_and_commit, git_run
from tests.test_cache_roundtrip import EMPTY, KEY, SAMPLE

RECORD = ir.encode_record(KEY, SAMPLE)
META_END = ir.verify_record(RECORD, KEY)
META = RECORD[ir.HEADER.size:META_END]
PACKED = RECORD[META_END:-32]


def signed(body):
    return body + sha256(body).digest()


def build(meta=META, packed=PACKED):
    return signed(ir.HEADER.pack(b"GFB1", 1, 0, KEY, len(meta), len(meta) + len(packed)) + meta + packed)


def rejected(data):
    with pytest.raises(ValueError):
        ir.decode_record(data, KEY, expected_text="\ufeffé\r\n;")


def test_every_truncation_digest_framing_and_header():
    for i in range(len(RECORD)):
        rejected(RECORD[:i])
    rejected(RECORD + b"!")
    rejected(RECORD[:-1] + bytes([RECORD[-1] ^ 1]))
    for idx, value in enumerate([b"GFB0", 2, 1, bytes(32), 0xffffffff, 0xffffffff]):
        fields = list(ir.HEADER.unpack_from(RECORD))
        fields[idx] = value
        rejected(signed(ir.HEADER.pack(*fields) + META + PACKED))
    rejected(build(packed=PACKED + b"!"))
    rejected(build(packed=PACKED[:-1]))
    rejected(build(meta=META.ljust(262145)))
    rejected(build(packed=PACKED.ljust(1 << 20)))
    with pytest.raises(ValueError):
        ir.decode_record(RECORD, KEY, expected_text="\ufeffA\r\n;")


@pytest.mark.parametrize("meta", [
    b"\xff", b"{}", b'{"line":2,"line":1}', b'{"other":3}', b'[NaN]', b'[Infinity]',
    b"[" * 5000 + b"]" * 5000, META + b"[]", META.replace(b"25", b"2.5", 1),
])
def test_json_syntax_nesting_objects_and_numbers(meta):
    rejected(build(meta))


@pytest.mark.parametrize("path,value", [
    ((0,), False), ((1,), -1), ((2,), 1), ((3, 0, 0), "path"), ((3, 0, 1), 3),
    ((3, 0, 3), 16385), ((4, 0), []), ((4, 0, 0), True), ((5, 0, 0), False),
    ((5, 0, 2), [[["nested"]]]), ((6, 0, 1), "py-unknown"), ((7, 0, 0), -1),
    ((7, 0, 1), "bad-form"), ((7, 0, 3), 2**32), ((7, 0, 4), "bad"), ((7, 0, 7), 16),
    ((7, 1, 3), "js-fake"), ((7, 1, 7), 0), ((7, 2, 2, 3), False), ((7, 2, 2, 5), []),
    ((8, 0, 1), False), ((8, 0, 0), "x" * 8193), ((9, 1), "maybe"), ((9, 2), ["z", "a"]),
    ((10,), ["I", "I"]), ((11,), 0), ((12,), 2**32), ((13,), 131073), ((14,), False),
])
def test_valid_checksum_invalid_metadata(path, value):
    meta = row = json.loads(META)
    for index in path[:-1]:
        row = row[index]
    row[path[-1]] = value
    rejected(build(json.dumps(meta).encode()))


def test_packed_section_bounds_and_coordinates():
    rust = 2 * (16 + 4 * 4)
    for offset, value in (
        (12, 0xffffffff), (16, 0xffffffff), (16, 1), (rust + 1, 0),
        (rust + 5, 0xffffffff), (rust + 9, 0), (rust + 9, 0xffffffff),
        (rust + 15 + 5, 1), (rust + 15 + 1, 0xffffffff),
    ):
        data = bytearray(PACKED)
        struct.pack_into(">I", data, offset, value)
        rejected(build(packed=data))
    for offset in (rust, rust + 13):
        data = bytearray(PACKED)
        data[offset] = 255
        rejected(build(packed=data))


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    root = tmp_path / "checkout"
    root.mkdir()
    return root


def test_vetoes_and_home_priority(repo, tmp_path, monkeypatch):
    override = Path(os.environ["GOODFENCE_STATE_DIR"])
    for name, value in (("CI", "0"), ("GOODFENCE_NO_CACHE", "1")):
        with monkeypatch.context() as patch:
            patch.setenv(name, value)
            with storage.BlobCacheStore(repo) as store:
                assert store.directory is None
    monkeypatch.delenv("HOME")
    monkeypatch.setenv("XDG_STATE_HOME", "relative")
    assert storage.resolve_cache_dir(repo) is None
    assert not override.exists()
    monkeypatch.setenv("HOME", str(tmp_path))
    assert storage.resolve_cache_dir(repo) == override / "cache/blobs"
    monkeypatch.setenv("GOODFENCE_STATE_DIR", "rel")
    assert storage.resolve_cache_dir(repo) is None
    monkeypatch.delenv("GOODFENCE_STATE_DIR")
    suffix = "goodfence/cache/blobs"
    assert storage.resolve_cache_dir(repo) == tmp_path / ".local/state" / suffix
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    assert storage.resolve_cache_dir(repo) == tmp_path / "xdg" / suffix


def test_checkout_linked_worktree_admin_and_policy(repo, tmp_path, monkeypatch):
    git_init_and_commit(repo, {"f": "x"})
    linked = tmp_path / "linked"
    git_run(repo, "worktree", "add", "--detach", str(linked))
    policy = tmp_path / "policy"
    for path in (repo, linked, repo / ".git", repo / ".git/worktrees/linked", tmp_path / ".goodfence", policy):
        target = path / "cache-state"
        monkeypatch.setenv("GOODFENCE_STATE_DIR", str(target))
        with storage.BlobCacheStore(linked, policy_paths=[policy]) as store:
            store.put(KEY, SAMPLE)
            assert store.directory is None
        assert not target.exists()


@pytest.mark.parametrize("problem", ["symlink", "writable", "foreign", "private", "shard"])
def test_unsafe_components(repo, tmp_path, monkeypatch, problem):
    parent = tmp_path / "parent"
    parent.mkdir()
    state = parent / "base"
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(state))
    if problem == "symlink":
        parent.rmdir()
        parent.symlink_to(tmp_path)
    elif problem == "writable":
        parent.chmod(0o777)
    elif problem == "foreign":
        uid = os.geteuid()
        monkeypatch.setattr(os, "geteuid", lambda: uid + 100)
    elif problem == "private":
        state.mkdir()
        state.chmod(0o755)
    else:
        state.mkdir(mode=0o700)
        (state / "cache").mkdir(mode=0o700)
        (state / "cache/blobs").mkdir(mode=0o700)
        (state / "cache/blobs" / KEY.hex()[:2]).symlink_to(tmp_path)
    with storage.BlobCacheStore(repo) as store:
        store.put(KEY, SAMPLE)
        assert store.get(KEY) is None
    assert not (tmp_path / KEY.hex()).exists()
    if problem != "shard":
        assert not (state / "cache").exists()


@pytest.mark.parametrize("problem", ["symlink", "hardlink", "mode", "fifo", "directory", "oversize"])
def test_unsafe_leaf(repo, tmp_path, problem):
    with storage.BlobCacheStore(repo) as store:
        store.put(KEY, SAMPLE)
        leaf = store.directory / KEY.hex()[:2] / KEY.hex()
        target = tmp_path / "original"
        leaf.rename(target)
        if problem == "symlink":
            leaf.symlink_to(target)
        elif problem == "hardlink":
            os.link(target, leaf)
        elif problem == "mode":
            leaf.write_bytes(RECORD)
            leaf.chmod(0o644)
        elif problem == "fifo":
            os.mkfifo(leaf, 0o600)
        elif problem == "directory":
            leaf.mkdir()
        else:
            leaf.write_bytes(bytes(ir.MAX_RECORD_BYTES + 1))
            leaf.chmod(0o600)
        before = leaf.lstat()
        assert store.get(KEY) is None
        store.put(KEY, EMPTY)
        if problem != "oversize":
            assert leaf.lstat() == before
        assert target.read_bytes() == RECORD


@pytest.mark.parametrize("fault,code", [("write", errno.ENOSPC), ("fsync", errno.EDQUOT),
                                        ("open", errno.EMFILE), ("replace", errno.EACCES)])
def test_io_failures_and_admission_leave_cold_result(repo, monkeypatch, fault, code):
    def fail(*args, **kwargs):
        raise OSError(code, "injected")

    with storage.BlobCacheStore(repo) as store, blob_cache_scope(store):
        with monkeypatch.context() as patch:
            patch.setattr(os, fault, fail)
            assert get_or_extract_blob_facts(KEY, lambda: SAMPLE) is SAMPLE
        assert not list(store.directory.glob("*/*"))
        oversized = replace(SAMPLE, functions=SAMPLE.functions * 4097)
        assert get_or_extract_blob_facts(KEY, lambda: oversized) is oversized
        assert store.get(KEY) is None
        with pytest.raises(OSError, match="source"):
            get_or_extract_blob_facts(KEY, lambda: (_ for _ in ()).throw(OSError("source")))


def test_private_root_mode_change_disables_io(repo):
    with storage.BlobCacheStore(repo) as store:
        store.put(KEY, SAMPLE)
        assert store.get(KEY) == SAMPLE
        store.directory.chmod(0o755)
        assert store.get(KEY) is None
        store.put(KEY, EMPTY)
        store.directory.chmod(0o700)
        assert store.get(KEY) == SAMPLE


@pytest.mark.parametrize("section,tag,args", [
    (5, "cs-namespace", ["N"]), (5, "kotlin-package", ["pkg"]),
    (6, "cpp-include", [1, "h"]), (6, "js-import", ["mod", 1]), (6, "cs-using", ["N", 1]),
    (6, "swift-import", ["Lib", 1]), (6, "kotlin-import", ["Lib", 1]),
    (6, "py-import", [1, None, ["m"], [None]]), (6, "py-from", [1, None, "m", 0, ["x"], ["y"]]),
    (7, "py-import", [1, 0, ["m"], [None]]), (7, "py-from", [1, 0, "m", 0, ["x"], ["y"]]),
    (7, "py-load", [1, 0, "__import__", False, "mod", None, "arg", ["child"]]),
])
def test_r2_closed_ops(section, tag, args):
    meta = json.loads(META)

    def record(where, name, values):
        rows = meta.copy()
        rows[where] = [[0, name, values]]
        return build(json.dumps(rows).encode())

    ir.decode_record(record(section, tag, args), KEY, expected_text="\ufeffé\r\n;")
    for index, value in enumerate(args):
        wrong = 1 if type(value) is bool else True
        rejected(record(section, tag, [*args[:index], wrong, *args[index + 1:]]))
    rejected(record(section, tag, args[:-1]))
    rejected(record(section, tag, args + [None]))
    rejected(record(section, "unknown", args))
    rejected(record(5 if section != 5 else 6, tag, args))


@pytest.mark.parametrize("normalized", [False, True])
def test_r2_rust_line_tamper(normalized):
    data = bytearray(PACKED)
    # Two statements, then two 29-byte streams. The semicolon is on line two.
    struct.pack_into(">I", data, 64 + 29 * normalized + 15 + 1, 1)
    rejected(build(packed=data))


@pytest.mark.parametrize("newline", ["\n", "\r", "\r\n"])
def test_r2_rust_multiline_views(newline):
    from goodfence.langs.rust import _code

    source = '/* first\nsecond */\nlet s = r"one\ntwo";\nnext();'
    text = source.replace("\n", newline)
    facts = replace(EMPTY, rust_tokens=_code(text), rust_layer_tokens=_code(source))
    assert ir.decode_record(ir.encode_record(KEY, facts), KEY, expected_text=text) == facts
