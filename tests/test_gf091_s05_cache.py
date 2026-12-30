"""Bounded interpreter dispatch, serial recovery and shard contention."""

import concurrent.futures as futures
import fcntl
import gc
import os
import pickle
import sys
from threading import Event
from types import SimpleNamespace
import weakref

import pytest

from goodfence import cache_store as cache
from goodfence.blob_facts import active_blob_cache, blob_cache_scope
from goodfence.langs import rust
from tests.test_cache_roundtrip import EMPTY


@pytest.fixture
def backend(tmp_path, monkeypatch):
    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    repo = tmp_path / "repo"
    repo.mkdir()
    return cache.BlobCacheStore(repo)


class RecordedFuture(futures.Future):
    def __init__(self, pool, job):
        super().__init__()
        self.pool = pool
        self.job = job

    def result(self):
        self.pool.events.append(("collect", self.job))
        self.pool.outstanding -= 1
        return super().result()


class Pool:
    """Control which jobs complete together, including before the caller returns."""

    def __init__(self, store):
        self.store = store
        self.events = []
        self.workers = []
        self.outstanding = self.peak = 0
        self.replies = {}
        self.defer = False
        self.failure = None
        self.slices = []
        self.futures = []

    def create(self, workers):
        self.workers.append(workers)
        return self

    def __enter__(self):
        if self.failure == "setup":
            raise RuntimeError("setup")
        return self

    def submit(self, worker, scan, job, blobs, shared):
        label = job[0] if isinstance(job, tuple) else job
        self.events.append(("submit", label))
        self.slices.append(tuple(blobs))
        self.outstanding += 1
        self.peak = max(self.peak, self.outstanding)
        if self.failure == "serialize":
            raise pickle.PicklingError("cannot serialize")
        future = RecordedFuture(self, label)
        self.futures.append(weakref.ref(future))
        if not self.defer:
            value = self.replies.get(label, label)
            if isinstance(value, BaseException):
                future.set_exception(value)
            else:
                future.set_result(value)
        return future

    def shutdown(self, *, wait, cancel_futures):
        os.fstat(self.store._root)
        self.events.append(("join", wait, cancel_futures))
        if self.failure == "join":
            raise RuntimeError("failed to join")


@pytest.fixture
def pool(backend, monkeypatch):
    fake = Pool(backend)
    version = SimpleNamespace(version_info=(3, 14), get_int_max_str_digits=sys.get_int_max_str_digits)
    monkeypatch.setattr(cache, "sys", version)
    monkeypatch.setattr(futures, "InterpreterPoolExecutor", fake.create, raising=False)
    monkeypatch.setattr(os, "process_cpu_count", lambda: 12, raising=False)
    return fake


def jobs():
    sizes = (2, 5, 7, 3, 6, 7)
    groups = [(size, (i, "missing"), i) for i, size in enumerate(sizes)]
    return groups, {i: (bytes([i]), "view") for i in range(len(groups))}


def test_bounded_submissions_largest_local_and_original_index_order(backend, pool):
    groups, raw = jobs()

    class Blobs(dict):
        def __getitem__(self, key):
            pool.events.append(("slice", key))
            return super().__getitem__(key)

    blobs = Blobs(raw)

    def local(job, mapping):
        assert mapping is blobs
        pool.events.append(("local", job))
        return job

    with backend:
        fd = backend._root
        assert backend.map_groups(local, groups, blobs) == list(range(6))
        os.fstat(fd)
    with pytest.raises(OSError):
        os.fstat(fd)
    assert pool.workers == [2] and pool.peak == 2
    assert pool.slices == [(5,), (4,), (1,), (3,), (0,)]
    assert pool.events == [
        ("slice", 5), ("submit", 5), ("slice", 4), ("submit", 4), ("local", 2),
        ("collect", 4), ("collect", 5), ("slice", 1), ("submit", 1), ("slice", 3), ("submit", 3),
        ("collect", 1), ("collect", 3), ("slice", 0), ("submit", 0), ("collect", 0), ("join", True, False),
    ]
    assert all(ref() is None for ref in pool.futures)


def test_wait_first_completed_refills_only_vacancies(backend, pool, monkeypatch):
    pool.defer = True
    waits = []
    wait = futures.wait

    def finish_one(pending, *, return_when):
        assert return_when == futures.FIRST_COMPLETED
        waits.append(tuple(f.job for f in pending))
        ready = min(pending, key=lambda f: f.job)
        ready.set_result(ready.job)
        return wait(pending, return_when=return_when)

    monkeypatch.setattr(futures, "wait", finish_one)
    with backend:
        assert backend.map_groups(lambda job, raw: job, *jobs()) == list(range(6))
    assert waits == [(5, 4), (5, 1), (5, 3), (5, 0), (5,)]
    assert pool.peak == 2 and pool.outstanding == 0


def test_second_worker_none_discards_every_group(backend, pool, monkeypatch):
    # Exactly 8 Mi code units. The local and first background results are
    # deliberately unusable, so even a partial merge would fail.
    files = {f"{name}/src/lib.rs": f"fn {name}() {{}}" for name in "abcd"}
    files["a/src/lib.rs"] += "//" + " " * ((8 << 20) - 2 - sum(map(len, files.values())))
    raw = {p: (s.encode(), "utf8-lf") for p, s in files.items()}
    expected = rust.scan_rust(files)
    pool.replies.update(b="bad partial", c=None)
    original = rust._scan_crate
    calls = []

    def scan(job, blobs):
        calls.append(job[0])
        if len(calls) == 1:
            return "bad local"
        assert pool.events[-1] == ("join", True, True)
        return original(job, blobs)

    monkeypatch.setattr(rust, "_scan_crate", scan)
    with backend, blob_cache_scope(backend):
        assert rust.scan_rust(files, raw_blobs=raw) == expected
    assert pool.events == [("submit", "b"), ("submit", "c"), ("collect", "b"), ("collect", "c"),
                           ("join", True, True)]
    assert calls == ["a", "a", "b", "c", "d"]


def test_serial_error_surfaces_after_full_retry(backend, pool, monkeypatch):
    files = {"a/src/lib.rs": "//" + " " * (8 << 20), "b/src/lib.rs": ""}
    raw = {"b/src/lib.rs": (b"", "utf8-lf")}
    attempts = []

    def fail(job, blobs):
        attempts.append(job[0])
        raise ValueError(f"attempt {len(attempts)}")

    monkeypatch.setattr(rust, "_scan_crate", fail)
    with backend, blob_cache_scope(backend), pytest.raises(ValueError, match="attempt 2"):
        rust.scan_rust(files, raw_blobs=raw)
    assert attempts == ["a", "a"]
    assert pool.events == [("submit", "b"), ("join", True, True)]


@pytest.mark.parametrize("failure", ["setup", "serialize", "local", "none", "worker", "collect", "interrupt"])
def test_failures_cancel_before_retry(backend, pool, failure, monkeypatch):
    pool.failure = failure
    if failure == "worker":
        pool.replies[4] = RuntimeError("worker")
    if failure == "collect":
        pool.defer = True

        def broken(*args, **kwargs):
            raise RuntimeError("wait")

        monkeypatch.setattr(futures, "wait", broken)

    def local(job, blobs):
        if failure == "local":
            raise RuntimeError("local")
        if failure == "interrupt":
            raise KeyboardInterrupt
        return None if failure == "none" else job

    with backend:
        if failure == "interrupt":
            with pytest.raises(KeyboardInterrupt):
                backend.map_groups(local, *jobs())
        else:
            assert backend.map_groups(local, *jobs()) is None
        os.fstat(backend._root)
    assert pool.events[-1] == ("join", True, True)
    assert sum(event[0] == "submit" for event in pool.events) <= 2
    if failure == "worker":
        assert pool.events[-3:-1] == [("collect", 4), ("collect", 5)]


def test_fatal_join_keeps_borrowed_root_open(backend, pool):
    pool.failure = "join"
    with pytest.raises(RuntimeError, match="failed to join"), backend:
        root = backend._root
        backend.map_groups(lambda *args: None, *jobs())
    try:
        os.fstat(root)
        assert backend._root is None
    finally:
        os.close(root)


@pytest.mark.parametrize(("cpus", "workers"), [(None, 0), (1, 0), (2, 1), (3, 2), (80, 2)])
def test_cpu_and_environment_gates(backend, pool, monkeypatch, cpus, workers):
    monkeypatch.setattr(os, "process_cpu_count", lambda: cpus, raising=False)

    def run():
        return backend.map_groups(lambda job, blobs: job, *jobs())

    assert run() is None
    with backend:
        for name in ("CI", "GOODFENCE_NO_CACHE"):
            with monkeypatch.context() as patch:
                patch.setenv(name, "1")
                assert run() is None
        assert not pool.workers
        assert run() == (list(range(6)) if workers else None)
    assert pool.workers == ([workers] if workers else [])
    assert pool.peak == workers


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("error", [True, False])
def test_worker_restores_gc_context_and_borrowed_descriptor(backend, enabled, error):
    def scan(job, blobs):
        worker = active_blob_cache()
        assert worker is not backend and worker._pool is None and worker._root == backend._root
        assert not gc.isenabled()
        if not enabled:
            gc.enable()
        if error:
            raise ValueError("scan")
        return job

    initial = gc.isenabled()
    try:
        with backend, blob_cache_scope(backend):
            (gc.enable if enabled else gc.disable)()
            shared = backend.directory, backend._root, cache.compute_checker_build_sha256(), sys.get_int_max_str_digits()
            assert cache._worker(scan, 1, {}, (*shared[:2], "different", shared[-1])) is None
            assert cache._worker(scan, 1, {}, (*shared[:3], shared[-1] + 1)) is None
            if error:
                with pytest.raises(ValueError, match="scan"):
                    cache._worker(scan, 1, {}, shared)
            else:
                assert cache._worker(scan, 1, {}, shared) == 1
            assert gc.isenabled() == enabled
            assert active_blob_cache() is backend
            os.fstat(backend._root)
    finally:
        (gc.enable if initial else gc.disable)()


def test_real_interpreters_return_only_compact_records_and_retry_unpicklable(backend, monkeypatch):
    monkeypatch.setattr(os, "process_cpu_count", lambda: 3, raising=False)
    groups, raw = [], {}
    for i in range(4):
        rel = f"p{i}/src/lib.rs"
        text = f"mod inline {{ use std::io; fn f{i}() {{}} }}"
        files = {rel: ("lib.rs", text)}
        raw[rel] = text.encode(), "utf8-lf"
        groups.append((len(text), files, (f"p{i}", {}, files, True, None)))
    expected = [rust._scan_crate(job, raw) for _, _, job in groups]
    with backend, blob_cache_scope(backend):
        actual = backend.map_groups(rust._scan_crate, groups, raw)
        if sys.version_info < (3, 14):
            assert actual is None
            return
        assert actual == expected
        assert b"RustTokenFact" not in pickle.dumps(actual)
        assert len(list(backend.directory.glob("*/*"))) == 4
        groups[1] = (1, {}, lambda: None)
        assert backend.map_groups(rust._scan_crate, groups, raw) is None
        os.fstat(backend._root)


def test_concurrent_same_shard_priming_transient_release(backend, monkeypatch):
    first, second = bytes(32), bytes(31) + b"b"
    reserve = cache._reserve
    holding, release = Event(), Event()
    sleeps = []

    def block_first(fd, name, size):
        if name == first.hex():
            holding.set()
            assert release.wait(5)
        reserve(fd, name, size)

    def backoff(duration):
        sleeps.append(duration)
        release.set()
        writer.result(timeout=5)

    monkeypatch.setattr(cache, "_reserve", block_first)
    monkeypatch.setattr(cache, "time", SimpleNamespace(sleep=backoff))
    with backend, futures.ThreadPoolExecutor(max_workers=1) as executor:
        writer = executor.submit(backend.put, first, EMPTY)
        assert holding.wait(5)
        try:
            backend.put(second, EMPTY)
        finally:
            release.set()
        assert len(sleeps) == 1 and 0.001 <= sleeps[0] <= 0.005
        assert backend.get(first) == backend.get(second) == EMPTY
        assert backend.contention_drops == 0


def test_held_lock_bounded_jitter_and_drop_count(backend, monkeypatch):
    key = bytes(32)
    sleeps, attempts, draws = [], [], []
    lock = fcntl.flock

    def acquire(fd, flags):
        attempts.append(flags)
        lock(fd, flags)

    def draw(limit):
        draws.append(limit)
        return len(draws) - 1

    with backend, backend._shard(key, True) as (fd, name):
        lock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        monkeypatch.setattr(cache, "time", SimpleNamespace(sleep=sleeps.append))
        monkeypatch.setattr(cache.secrets, "randbelow", draw)
        monkeypatch.setattr(fcntl, "flock", acquire)
        backend.put(key, EMPTY)
        assert attempts == [fcntl.LOCK_EX | fcntl.LOCK_NB] * 6
        assert draws == [5] * 5
        assert sleeps == [0.001, 0.002, 0.003, 0.004, 0.005]
        assert sum(sleeps) <= 0.025
        assert backend.contention_drops == 1
        assert backend.get(key) is None and not os.listdir(fd)


@pytest.mark.parametrize("stage", ["acquire", "reserve", "fsync"])
def test_no_retry_for_other_lock_or_publication_errors(backend, monkeypatch, stage):
    calls = []

    def fail(*args):
        calls.append(stage)
        if stage == "acquire":
            raise PermissionError
        raise BlockingIOError

    owner, name = {"acquire": (fcntl, "flock"), "reserve": (cache, "_reserve"), "fsync": (os, "fsync")}[stage]
    with backend:
        with monkeypatch.context() as patch:
            patch.setattr(owner, name, fail)
            patch.setattr(cache, "time", SimpleNamespace(sleep=lambda _: pytest.fail("unexpected retry")))
            backend.put(bytes(32), EMPTY)
        assert calls == [stage]
        assert backend.contention_drops == 0 and not list(backend.directory.glob("*/*"))


def test_worker_contention_count_reaches_caller(backend, monkeypatch):
    monkeypatch.setattr(os, "process_cpu_count", lambda: 2, raising=False)
    path, text = "src/lib.rs", "use std::io;"
    job = ("root", {}, {path: ("lib.rs", text)}, False, ())
    raw = {path: (text.encode(), "utf8-lf")}
    groups = [(100, {}, ("empty", {}, {}, False, ())), (len(text), (path,), job)]
    with backend, blob_cache_scope(backend):
        expected = rust._scan_crate(job, raw)
        [record] = backend.directory.glob("*/*")
        key = bytes.fromhex(record.name)
        record.unlink()
        with backend._shard(key, True) as (fd, name):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            rows = backend.map_groups(rust._scan_crate, groups, raw)
            if sys.version_info < (3, 14):
                assert rows is None
                return
            assert rows[1] == expected
            assert backend.contention_drops == 1 and not record.exists()


def test_worker_failure_releases_partials_with_gc_paused(backend, pool):
    class Payload:
        pass

    def local(*args):
        nonlocal ref
        result = Payload()
        ref = weakref.ref(result)
        return result

    ref = None
    pool.replies[4] = ValueError("failed")
    enabled = gc.isenabled()
    try:
        gc.disable()
        with backend:
            assert backend.map_groups(local, *jobs()) is None
            assert ref() is None
            assert all(f() is None for f in pool.futures)
    finally:
        if enabled:
            gc.enable()


def test_rust_dispatch_size_and_raw_input_gates(backend, pool):
    small = {"a/src/lib.rs": "//" + "é" * ((8 << 20) - 3), "b/src/lib.rs": ""}
    raw = {p: (text.encode(), "utf8-lf") for p, text in small.items()}
    with backend, blob_cache_scope(backend):
        rust.scan_rust(small, raw_blobs=raw)
        rust.scan_rust({**small, "b/src/lib.rs": " "})
    assert not pool.workers  # Count decoded code units, even when UTF-8 is much larger.
