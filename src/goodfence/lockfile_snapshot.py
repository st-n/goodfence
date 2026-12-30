"""Directory-aware, bounded evidence for monitored Cargo.lock paths."""

from collections.abc import Iterator
from dataclasses import dataclass
import os
from pathlib import Path
import stat

from goodfence.config_values import guard_key
from goodfence import git_io, source_io
from goodfence.lockfile_cargo import (
    MAX_LOCKFILE_BYTES,
    MAX_LOCKFILE_FINDINGS,
    MAX_LOCKFILE_TOTAL_BYTES,
    CargoInputError,
    cargo_input_finding,
    compare_cargo_locks,
    parse_cargo_lock,
)
from goodfence.lockfile_config import CargoLockPolicy, MAX_LOCKFILE_PATHS
from goodfence.model import Finding


@dataclass(frozen=True, slots=True)
class CargoPair:
    path: str
    before: bytes | None
    after: bytes | None
    findings: tuple[Finding, ...]


@dataclass(frozen=True, slots=True)
class _Entry:
    reason: str = ""
    oid: str | None = None
    signature: tuple[int, ...] = ()
    parents: tuple = ()


def _prefixes(path):
    prefix = ""
    for part in path.split("/"):
        if part in ("", ".", ".."):
            raise ValueError("invalid Cargo.lock path")
        prefix += part
        yield prefix
        prefix += "/"


def _tree(repo, revision, paths):
    entries, error = git_io.list_tree_entries_with_dirs_raw(repo, revision)
    if error:
        raise OSError(error)
    wanted = {guard_key(prefix) for path in paths for prefix in _prefixes(path)}
    spellings = {}
    for raw in entries:
        name = raw.decode("utf-8", "surrogateescape")
        folded = guard_key(name)
        if folded in wanted:
            spellings.setdefault(folded, set()).add(name)

    def inspect(path):
        for prefix in _prefixes(path):
            names = spellings.get(guard_key(prefix))
            if not names:
                return _Entry("missing")
            if names != {prefix}:
                return _Entry("alias")
            mode, kind, oid = entries[prefix.encode()]
            if mode == "120000":
                return _Entry("symlink")
            if mode == "160000":
                return _Entry("gitlink")
            if prefix != path:
                if kind != "tree":
                    return _Entry("ancestor")
            elif kind == "tree":
                return _Entry("directory")
            elif mode in {"100644", "100755"} and kind == "blob":
                return _Entry(oid=oid)
            else:
                return _Entry("nonregular")

    return {path: inspect(path) for path in paths}


def _spelling(fd, component):
    found = False
    folded = guard_key(component)
    with os.scandir(fd) as entries:
        for entry in entries:
            if entry.name == component:
                found = True
            elif guard_key(entry.name) == folded:
                return "alias"
    return "" if found else "missing"


def _binding(repo, path, gitlinks):
    parents = []
    # An unpopulated submodule can have no on-disk ancestors at all.
    for prefix in _prefixes(path):
        if prefix.encode() in gitlinks:
            return _Entry("gitlink")

    def result(reason, signature=()):
        return _Entry(reason, signature=signature, parents=tuple(parents))

    fd = source_io.open_dir_nofollow(repo, ())
    try:
        for prefix in _prefixes(path):
            parents.append(source_io.file_signature(os.fstat(fd))[:5])
            component = prefix.rpartition("/")[2]
            issue = _spelling(fd, component)
            if issue:
                return result(issue)
            st = os.stat(component, dir_fd=fd, follow_symlinks=False)
            signature = source_io.file_signature(st)
            if stat.S_ISLNK(st.st_mode):
                return result("symlink", signature)
            if prefix == path:
                if stat.S_ISDIR(st.st_mode):
                    return result("directory", signature)
                if not stat.S_ISREG(st.st_mode):
                    return result("nonregular", signature)
                if st.st_nlink != 1:
                    return result("hardlink", signature)
                current = source_io.layer_worktree_stat(repo, path)
                if current is None or source_io.file_signature(current) != signature:
                    raise OSError("Cargo.lock changed during preflight")
                return result("", signature)
            if not stat.S_ISDIR(st.st_mode):
                return result("ancestor", signature)
            child = source_io._child_dir(fd, component, create=False, mode=0)
            os.close(fd)
            fd = child
            if source_io.file_signature(os.fstat(fd))[:5] != signature[:5]:
                raise OSError("Cargo.lock ancestor changed during preflight")
    finally:
        os.close(fd)


def _worktree(repo, paths):
    listing, error = git_io.list_worktree_paths_raw(repo)
    if error or listing is None:
        raise OSError(error or "Cargo lockfile monitoring requires a Git comparison base.")
    gitlinks = {raw for raw, marker in listing.items() if marker == "gitlink"}
    return {path: _binding(repo, path, gitlinks) for path in paths}


def _checkpoint(repo, paths, expected):
    try:
        if _worktree(repo, paths) != expected:
            raise ValueError("Cargo.lock worktree binding changed during check")
    except OSError as exc:
        raise ValueError("cannot verify Cargo.lock worktree bindings") from exc


def _budgets(entries, metadata):
    """Charge physical paths on this side even if multiple paths share an OID."""
    total = 0
    errors = {}
    for path, entry in entries.items():
        if entry.reason:
            kind = "missing" if entry.reason == "missing" else "malformed"
            errors[path] = CargoInputError(kind, entry.reason)
            continue
        if entry.oid is None:
            size = entry.signature[6]
        else:
            kind, size = metadata.get(entry.oid, (None, None))
            if kind != "blob" or type(size) is not int or size < 0:
                raise OSError("invalid Cargo.lock blob metadata")
        total += size
        if size > MAX_LOCKFILE_BYTES:
            errors[path] = CargoInputError("limit", "bytes")
        elif total > MAX_LOCKFILE_TOTAL_BYTES:
            errors[path] = CargoInputError("limit", "total-bytes")
    return errors


def _read_pair(repo, path, left, right, metadata):
    oids = [left.oid]
    if right.oid and right.oid != left.oid:
        oids.append(right.oid)
    blobs, error = git_io.read_blobs_batch(
        repo, oids, max_bytes=MAX_LOCKFILE_BYTES, max_total_bytes=MAX_LOCKFILE_TOTAL_BYTES,
    )
    if error:
        raise OSError(error)
    for oid in oids:
        if oid not in blobs or len(blobs[oid]) != metadata[oid][1]:
            raise OSError("Cargo.lock blob length mismatch")
    before = blobs[left.oid]
    if right.oid:
        after = blobs[right.oid]
    else:
        after = source_io.read_layer_worktree_bytes(
            repo, path, MAX_LOCKFILE_BYTES,
            listed=right.signature[:3], seen={}, limit_cause="bytes",
            expected_signature=right.signature,
        )
    return CargoPair(path, before, after, ())


def read_cargo_pairs(
    repo: Path,
    base_oid: str,
    candidate_tree: str | None,
    paths: tuple[str, ...],
) -> Iterator[CargoPair]:
    """Preflight both sides, then stream bounded pairs in physical path order."""
    if not paths:
        return
    if len(paths) > 2 * MAX_LOCKFILE_PATHS:
        raise ValueError("too many monitored Cargo.lock paths")
    paths = tuple(sorted(set(paths)))
    base = _tree(repo, base_oid, paths)
    if candidate_tree is None:
        candidate = _worktree(repo, paths)
    elif candidate_tree == base_oid:
        candidate = base
    else:
        candidate = _tree(repo, candidate_tree, paths)
    oids = {entry.oid for side in (base, candidate) for entry in side.values() if entry.oid}
    metadata, error = git_io.cat_file_batch_check(repo, sorted(oids))
    if error:
        raise OSError(error)
    base_errors = _budgets(base, metadata)
    candidate_errors = _budgets(candidate, metadata)

    def verify():
        _checkpoint(repo, paths, candidate)

    immediate = candidate_tree is None and not source_io.track_layer_listing(verify)
    try:
        for path in paths:
            findings = tuple(
                cargo_input_finding(path, side, errors[path])
                for side, errors in (("base", base_errors), ("candidate", candidate_errors))
                if path in errors
            )
            if findings:
                yield CargoPair(path, None, None, findings)
            else:
                yield _read_pair(repo, path, base[path], candidate[path], metadata)
    finally:
        if immediate:
            try:
                verify()
            except ValueError as exc:
                raise OSError(str(exc)) from exc


def compare_cargo_pair(
    pair: CargoPair,
    policy: CargoLockPolicy,
    *,
    max_findings: int = MAX_LOCKFILE_FINDINGS,
) -> tuple[Finding, ...]:
    """Consume one snapshot. Equal bodies still require a full profile check."""
    def bounded(findings):
        if len(findings) > max_findings:
            error = CargoInputError("limit", "findings")
            return (cargo_input_finding(pair.path, "comparison", error),)
        return tuple(findings)

    if pair.findings:
        return bounded(pair.findings)
    if pair.before is None or pair.after is None:
        raise OSError("incomplete Cargo.lock pair")
    same = pair.before == pair.after
    findings = []
    try:
        before = parse_cargo_lock(pair.before)
    except CargoInputError as error:
        findings.append(cargo_input_finding(pair.path, "base", error))
        if same:
            findings.append(cargo_input_finding(pair.path, "candidate", error))
    if same:
        return bounded(findings)
    try:
        after = parse_cargo_lock(pair.after)
    except CargoInputError as error:
        findings.append(cargo_input_finding(pair.path, "candidate", error))
    if findings:
        return bounded(findings)
    return compare_cargo_locks(pair.path, before, after, policy, max_findings=max_findings)
