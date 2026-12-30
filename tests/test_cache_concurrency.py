"""Shard-local serialization, bounded occupancy and descriptor lifecycle."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import fcntl
import os
from pathlib import Path
from threading import Barrier

import pytest

from goodfence import cache_store as storage
from goodfence.model import RustTokenFact
from tests.test_cache_roundtrip import EMPTY, SAMPLE


def key(n):
    return n.to_bytes(32, "big")


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    repo = tmp_path / "work"
    repo.mkdir()
    with storage.BlobCacheStore(repo) as backend:
        backend.put(key(0), EMPTY)
        yield backend


def shard(store):
    return store.directory / "00"


def test_simultaneous_publication_readers_and_contention(store):
    ready = Barrier(6)
    values = [replace(SAMPLE, token_count=n) for n in range(4)]

    def worker(n):
        ready.wait(timeout=10)
        if n < 4:
            distinct = bytes([n + 1]) * 32
            for _ in range(40):
                store.put(key(0), values[n])
                store.put(distinct, values[n])
            assert store.get(distinct) == values[n]
        else:
            for _ in range(300):
                assert store.get(key(0)) in [EMPTY, *values]

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(worker, range(6)))
    assert store.get(key(0)) in values
    assert len(list(shard(store).iterdir())) == 1
    fd = os.open(shard(store), os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        store.put(key(1), SAMPLE)
        assert store.get(key(0)) in values
        assert store.get(key(1)) is None
    finally:
        os.close(fd)


def test_abandoned_temp_short_writes_and_interruption(store, monkeypatch):
    orphan = shard(store) / (".gfb1-" + "a" * 32 + ".tmp")
    orphan.touch(mode=0o600)
    unrelated = shard(store) / ".not-managed.tmp"
    unrelated.touch()
    write = os.write
    with monkeypatch.context() as patch:
        patch.setattr(os, "write", lambda fd, buf: write(fd, buf[:7]))
        store.put(key(1), SAMPLE)
    assert not orphan.exists() and unrelated.exists()
    assert store.get(key(1)) == SAMPLE
    for result in (0, -1):
        with monkeypatch.context() as patch:
            patch.setattr(os, "write", lambda fd, buf: result)
            store.put(key(1), EMPTY)
        assert store.get(key(1)) == SAMPLE
        assert not list(shard(store).glob(".gfb1-*"))


def test_count_eviction_order_and_recovery_after_interrupt(store, monkeypatch):
    for n in range(1, 256):
        store.put(key(n), EMPTY)
    paths = sorted(shard(store).iterdir())
    assert len(paths) == 256
    for path in paths:
        os.utime(path, ns=(1, 1))
    os.utime(paths[-1], ns=(0, 0))
    unlink = os.unlink
    def interrupted(path, **kwargs):
        if path == key(4).hex():
            raise InterruptedError
        return unlink(path, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "unlink", interrupted)
        store.put(key(256), EMPTY)
    assert not paths[-1].exists() and not paths[3].exists()
    assert paths[4].exists() and store.get(key(256)) is None
    for n in range(256, 262):
        store.put(key(n), SAMPLE)
    assert len(list(shard(store).iterdir())) == 192
    assert store.get(key(261)) == SAMPLE
    assert store.get(key(4)) is None


def test_bytes_eviction_and_read_timestamps(store):
    large = replace(EMPTY, rust_tokens=(RustTokenFact("STR", "a" * 800000, 1, 0),))
    for n in range(1, 6):
        store.put(key(n), large)
        os.utime(shard(store) / key(n).hex(), ns=(1, n))
    path = shard(store) / key(1).hex()
    assert store.get(key(1)) == large
    assert path.stat().st_mtime_ns == 1
    if hasattr(os, "O_NOATIME"):
        assert path.stat().st_atime_ns == 1
    store.put(key(6), large)
    assert sum(p.stat().st_size for p in shard(store).iterdir()) <= 3 << 20
    assert not path.exists()
    assert store.get(key(6)) == large


def test_descriptor_lifetime_and_failure(tmp_path, monkeypatch):
    fds = Path("/proc/self/fd")
    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    repo = tmp_path / "repo"
    repo.mkdir()
    before = set(fds.iterdir()) if fds.exists() else None
    for n in range(20):
        with storage.BlobCacheStore(repo) as cache:
            cache.put(key(n), EMPTY)
            assert cache.get(key(n)) == EMPTY
            assert cache.get(key(n + 100)) is None
            with monkeypatch.context() as patch:
                patch.setattr(os, "fstat", lambda fd: (_ for _ in ()).throw(PermissionError()))
                assert cache.get(key(n)) is None
                cache.put(key(n), SAMPLE)
    if before is not None:
        assert set(fds.iterdir()) == before
