"""Pinned importer inputs and locked policy publication."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from goodfence import git_io, policy_diff, source_io
from goodfence.agent import safeio
from goodfence.config import CONFIG_REL, GoodfenceConfig
from goodfence.layers import LayerSnapshot
from goodfence.policy_paths import POLICY_FILES, check_tree_policy_aliases, check_worktree_policy_aliases
from goodfence.policy_pins import verify_local_policy_pin


class _Refused(ValueError):
    """Only fixed messages from the coordinator are safe for diagnostics."""


def _require(ok, message):
    if not ok:
        raise _Refused(message)


def _policy(texts):
    bundle = policy_diff._build_policy_bundle(texts)
    _require(not bundle.errors and policy_diff.waiver_rows_valid(bundle), "invalid policy")
    return bundle.config


def _worktree(repo, identity):
    _require(not check_worktree_policy_aliases(repo), "unsafe policy path")
    texts, pins, stamps = {}, {}, {}
    for rel in POLICY_FILES:
        raw = mode = None
        try:
            fd = source_io.open_dir_nofollow(repo, (".goodfence",), root_identity=identity)
            try:
                raw, st = source_io._read_at(fd, Path(rel).name, 32 << 20)
                _require(st.st_nlink == 1 and len(raw) == st.st_size, "unsafe policy file")
                stamps[rel] = (source_io._identity(os.fstat(fd)), source_io._source_identity(st))
                mode = "100755" if st.st_mode & 0o111 else "100644"
                texts[rel] = raw.decode()
            finally:
                os.close(fd)
        except FileNotFoundError:
            pass
        pins[rel] = policy_diff.policy_pin_entry(raw, mode)
    return texts, pins, stamps


def _committed(repo, head):
    aliases, error = check_tree_policy_aliases(repo, head)
    _require(not error and not aliases, "invalid HEAD policy paths")
    entries, error = git_io.list_tree_entries_raw(repo, head)
    _require(not error, "HEAD listing failed")
    wanted = {p: entries[p.encode()] for p in POLICY_FILES if p.encode() in entries}
    blobs, error = git_io.read_blobs_batch(repo, [oid for _, _, oid in wanted.values()])
    _require(not error, "HEAD policy read failed")
    texts, pins = {}, {}
    for rel in POLICY_FILES:
        mode, _, oid = wanted.get(rel, (None, None, None))
        raw = blobs.get(oid)
        if oid:
            _require(raw is not None, "missing HEAD policy blob")
            texts[rel] = raw.decode()
        pins[rel] = policy_diff.policy_pin_entry(raw, mode)
    return _policy(texts), pins


@dataclass(frozen=True, slots=True)
class Session:
    repo: Path
    config: GoodfenceConfig
    texts: dict[str, str]
    snapshot: LayerSnapshot
    head: str | None
    drift: set[str]
    _identity: tuple[int, int]
    _pins: dict
    _stamps: dict
    _write: bool

    def revalidate(self, verify_inputs: Callable[[], None]) -> None:
        self.snapshot.verify()
        verify_inputs()
        _require(source_io._identity(self.repo.lstat()) == self._identity and
                 _worktree(self.repo, self._identity) == (self.texts, self._pins, self._stamps),
                 "repository or policy changed")
        if self.head:
            _require(git_io.resolve_commit(self.repo, "HEAD") == (self.head, None), "HEAD changed")
        if self._write and self.config.mode == "local":
            _require(not verify_local_policy_pin(self.repo, current=self._pins), "local policy pin changed")

    def publish(self, merged: str, verify_inputs: Callable[[], None]) -> bool:
        _require(self._write and not self.drift and not self.head, "publication refused")

        def transform(original):
            digest = sha256(original.encode()).hexdigest()
            _require(digest == self._pins[CONFIG_REL]["sha256"], "config changed")
            self.revalidate(verify_inputs)
            return merged

        _, changed = safeio.safe_rmw_repo_file(self.repo, CONFIG_REL, transform, root_identity=self._identity)
        return changed


def open_session(args, *, language: str) -> Session:
    root, fd = source_io._path_handle(args.root, directory=True, follow_links=False)
    try:
        identity = source_io._identity(os.fstat(fd))
    finally:
        os.close(fd)
    repo = root.resolve()
    top, error = git_io.discover_git_toplevel(repo)
    _require(not error and top in (None, repo), "expected repository root")
    texts, pins, stamps = _worktree(repo, identity)
    config = _policy(texts)
    head, drift = None, set()
    if args.verify:
        _require(top, "verification requires Git")
        head, error = git_io.resolve_commit(repo, "HEAD")
        _require(head and not error, "cannot pin HEAD")
        config, committed = _committed(repo, head)
        if pins != committed:
            drift.add("worktree-policy")
    if args.write:
        label = {"cpp": "C++", "csharp": "C#"}.get(language, language)
        _require(CONFIG_REL in texts and language in policy_diff.resolve_policy_langs(config, None),
                 f"writing requires an existing config with {label} enabled")
        if config.mode == "local":
            _require(not verify_local_policy_pin(repo, current=pins), "local policy pin missing or changed")

    snapshot = LayerSnapshot(repo, config, tree_oid=head)
    return Session(repo, config, texts, snapshot, head, drift, identity, pins, stamps, args.write)
