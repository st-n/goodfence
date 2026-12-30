"""Private, sharded storage for immutable GFB1 records.

Use one BlobCacheStore per invocation, as a context manager around blob_cache_scope.
Readers never lock. Writers serialize only within the selected shard.
"""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import gc
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time
from typing import NamedTuple

from goodfence.blob_facts import blob_cache_scope, cache_state_base, compute_checker_build_sha256
from goodfence.cache_ir import MAX_RECORD_BYTES, StatementPool, decode_record, encode_record
from goodfence.git_io import discover_git_toplevel, resolve_git_worktree_paths
from goodfence.model import BlobFacts
from goodfence.source_io import sticky_temp

SHARD_BYTES = 4 << 20
SHARD_ENTRIES = 256
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOATIME", 0)
_WRITE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_RECORD = re.compile("[a-f0-9]{64}")
_TEMP = re.compile(r"\.gfb1-[a-f0-9]{32}\.tmp")


def resolve_cache_dir(repo: Path, *, policy_paths=()) -> Path | None:
    """Apply environment vetoes before Git discovery or examining any state."""
    base = cache_state_base()
    if base is None or not base.name or {".git", ".goodfence"}.intersection(base.parts):
        return None
    try:
        root = repo.resolve(strict=True)
        if not root.is_dir():
            return None
        top, err = discover_git_toplevel(root)
        if err:
            return None
        roots = [root]
        if top is not None:
            roots, err = resolve_git_worktree_paths(top)
            if err or not roots:
                return None
        forbidden = [*roots, Path("/etc/goodfence"), *(Path(p).resolve() for p in policy_paths)]
        blobs = base / "cache/blobs"
        if any(base.is_relative_to(p) or p.is_relative_to(blobs) for p in forbidden):
            return None
        return blobs
    except (OSError, RuntimeError, ValueError):
        return None


def _directory(fd, private):
    info = os.fstat(fd)
    mode = stat.S_IMODE(info.st_mode)
    if private:
        safe = info.st_uid == os.geteuid() and mode == 0o700
    else:
        safe = sticky_temp(info) or (info.st_uid in (0, os.geteuid()) and not mode & 0o022)
    if not safe or not stat.S_ISDIR(info.st_mode):
        raise ValueError("unsafe cache directory")


def _child(parent, name, private, create):
    try:
        fd = os.open(name, _DIR, dir_fd=parent)
    except FileNotFoundError:
        if not create:
            raise
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        fd = os.open(name, _DIR, dir_fd=parent)
    try:
        _directory(fd, private)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _exists(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _open_root(path, create):
    fd = os.open("/", _DIR)
    try:
        _directory(fd, False)
        parts = path.parts[1:]
        for index, name in enumerate(parts):
            if (not sticky_temp(os.fstat(fd)) and _exists(fd, ".git")) or (_exists(fd, "HEAD") and (_exists(fd, "objects") or _exists(fd, "commondir"))):
                raise ValueError("cache below a Git worktree or administrative directory")
            old, fd = fd, _child(fd, name, index >= len(parts) - 3, create)
            os.close(old)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _regular(info):
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.geteuid() or info.st_nlink != 1):
        raise ValueError("unsafe cache entry")
    return info


def _read(fd, name):
    for _ in range(32):
        leaf = os.open(name, _READ, dir_fd=fd)
        try:
            info = os.fstat(leaf)
            if info.st_nlink == 0:
                continue  # Replaced between open and fstat. Acquire the new leaf.
            _regular(info)
            if info.st_size > MAX_RECORD_BYTES:
                raise ValueError("oversized cache entry")
            data = os.read(leaf, info.st_size + 1)
            if len(data) != info.st_size:
                raise ValueError("short cache read")
            return data
        finally:
            os.close(leaf)
    raise ValueError("unstable cache entry")


def _verify_destination(fd, name):
    try:
        leaf = os.open(name, _READ, dir_fd=fd)
    except FileNotFoundError:
        return
    try:
        _regular(os.fstat(leaf))
    finally:
        os.close(leaf)


def _reserve(fd, destination, size):
    prefix = destination[:2]
    records, temps = [], []
    used = size
    with os.scandir(fd) as entries:
        for entry in entries:
            name = entry.name
            if _TEMP.fullmatch(name):
                _regular(entry.stat(follow_symlinks=False))
                temps.append(name)
            elif name.startswith(prefix) and _RECORD.fullmatch(name):
                info = _regular(entry.stat(follow_symlinks=False))
                used += info.st_size
                records.append((info.st_mtime_ns, name, info.st_size))
            else:
                continue
            if len(records) + len(temps) > 2 * SHARD_ENTRIES:
                raise ValueError("unbounded cache shard")
    for name in temps:
        os.unlink(name, dir_fd=fd)
    # Include both a previous version and the temporary until atomic replace.
    count = len(records) + 1
    if count <= SHARD_ENTRIES and used <= SHARD_BYTES:
        return
    for _, name, length in sorted(records):
        if name == destination:
            continue
        os.unlink(name, dir_fd=fd)
        used -= length
        count -= 1
        if count <= 3 * SHARD_ENTRIES // 4 and used <= 3 * SHARD_BYTES // 4:
            return
    raise ValueError("insufficient cache capacity")


class _ContentionDrop(BlockingIOError):
    pass


def _publish(fd, name, data):
    for attempt in range(6):
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError as exc:
            if attempt == 5:
                raise _ContentionDrop from exc
            time.sleep((1 + secrets.randbelow(5)) / 1000)
    _reserve(fd, name, len(data))
    temp = f".gfb1-{secrets.token_hex(16)}.tmp"
    leaf = os.open(temp, _WRITE, 0o600, dir_fd=fd)
    try:
        try:
            _regular(os.fstat(leaf))
            view = memoryview(data)
            while view:
                written = os.write(leaf, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            os.fsync(leaf)
        finally:
            os.close(leaf)
        _verify_destination(fd, name)
        os.replace(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
        temp = None
    finally:
        if temp is not None:
            os.unlink(temp, dir_fd=fd)


class BlobCacheStore:
    """A failed or ineligible store behaves like a cold backend."""

    def __init__(self, repo: Path, *, policy_paths=()):
        self.directory = resolve_cache_dir(repo, policy_paths=policy_paths)
        self._root = None
        self._pool = StatementPool()
        self.contention_drops = 0

    def __enter__(self):
        if self._root is not None:
            raise ValueError("cache store already open")
        if self.directory is not None:
            try:
                self._root = _open_root(self.directory, True)
            except (OSError, ValueError):
                self.directory = None
        return self

    def __exit__(self, *exc):
        if self._root is not None:
            fd, self._root = self._root, None
            try:
                os.close(fd)
            except OSError:
                pass

    @contextmanager
    def _shard(self, key, create):
        if self.directory is None or type(key) is not bytes or len(key) != 32:
            raise ValueError("cache unavailable")
        name = key.hex()
        root = self._root
        borrowed = root is not None
        if borrowed:
            _directory(root, True)
        else:
            root = _open_root(self.directory, create)
        try:
            fd = _child(root, name[:2], True, create)
            try:
                yield fd, name
            finally:
                os.close(fd)
        finally:
            if not borrowed:
                os.close(root)

    def read_record(self, key: bytes) -> bytes | None:
        """Acquire bounded bytes. The caller must check framing and digest."""
        try:
            with self._shard(key, False) as (fd, name):
                return _read(fd, name)
        except (OSError, ValueError):
            return None

    def get(self, key: bytes, *, expected_text: str | None = None) -> BlobFacts | None:
        record = self.read_record(key)
        if record is not None:
            try:
                # For small records the intern table costs more than the shared tuples save.
                pool = self._pool if len(record) >= 16384 else None
                return decode_record(record, key, expected_text=expected_text, pool=pool)
            except ValueError:
                pass
        return None

    def put(self, key: bytes, facts: BlobFacts) -> None:
        if self.directory is None:
            return
        try:
            data = encode_record(key, facts)
            with self._shard(key, True) as (fd, name):
                _publish(fd, name, data)
        except _ContentionDrop:
            self.contention_drops += 1
        except (OSError, ValueError, OverflowError):
            pass

    def map_groups(self, scan, groups, raw_blobs):
        """Run independent groups on isolated GILs, borrowing the open store until join."""
        if sys.version_info < (3, 14) or self._root is None or len(groups) < 2 or cache_state_base() is None:
            return None
        pool = results = None
        try:
            from concurrent.futures import InterpreterPoolExecutor

            workers = min(2, len(groups) - 1, (os.process_cpu_count() or 1) - 1)
            if workers < 1:
                return None
            shared = self.directory, self._root, compute_checker_build_sha256(), sys.get_int_max_str_digits()
            pool = InterpreterPoolExecutor(workers)
            # Manage shutdown explicitly so a failed batch cancels queued jobs.
            pool = pool.__enter__()
            results = self._run_groups(pool, workers, scan, groups, raw_blobs, shared)
        except Exception:
            # Retry all groups serially, where genuine scan errors still surface.
            return None
        finally:
            if pool is not None:
                try:
                    pool.shutdown(wait=True, cancel_futures=results is None)
                except BaseException:
                    # A borrower may still be live. Never close or reuse its fd.
                    self._root = self.directory = None
                    raise
        return results

    def _run_groups(self, pool, workers, scan, groups, raw_blobs, shared):
        from concurrent.futures import FIRST_COMPLETED, wait

        order = iter(sorted(range(len(groups)), key=lambda i: -groups[i][0]))
        local = next(order)
        results = [None] * len(groups)
        pending = {}

        def refill():
            while len(pending) < workers and (index := next(order, None)) is not None:
                _, paths, job = groups[index]
                blobs = {p: raw_blobs[p] for p in paths if p in raw_blobs}
                pending[pool.submit(_worker, scan, job, blobs, shared)] = index
                del blobs

        complete = False
        try:
            refill()
            results[local] = scan(groups[local][2], raw_blobs)
            if results[local] is None:
                return None
            while pending:
                if all(f.done() for f in pending):
                    done = tuple(pending)
                else:
                    done = wait(pending, return_when=FIRST_COMPLETED)[0]
                failed = False
                for future in sorted(done, key=pending.__getitem__):
                    index = pending.pop(future)
                    try:
                        value = future.result()
                    except Exception as exc:
                        exc.__traceback__ = None
                        failed = True
                        continue
                    if isinstance(value, _WithDrops):
                        self.contention_drops += value.count
                        value = value.result
                    failed |= value is None
                    results[index] = value
                    del value
                del done, future
                if failed:
                    return None
                refill()
            complete = True
            return results
        finally:
            # A Future's exception traceback can keep this frame alive with GC off.
            if not complete:
                results.clear()
                pending.clear()


class _WithDrops(NamedTuple):
    result: object
    count: int


def _worker(scan, job, blobs, shared):
    directory, root, build, digits = shared
    if build != compute_checker_build_sha256() or digits != sys.get_int_max_str_digits():
        return None
    # Borrow the validated root for relative shard opens. Independent workers
    # do not retain intern tables, keeping the limit global across the scan.
    store = object.__new__(BlobCacheStore)
    store.directory, store._root, store._pool = directory, root, None
    store.contention_drops = 0
    enabled = gc.isenabled()
    try:
        gc.disable()
        with blob_cache_scope(store):
            result = scan(job, blobs)
            return _WithDrops(result, store.contention_drops) if store.contention_drops else result
    finally:
        (gc.enable if enabled else gc.disable)()
