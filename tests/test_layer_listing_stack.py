"""Worktree listing custody, checkpoint timing, and source views passed to the scanners."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import stat

import pytest

from goodfence import cli, git_io, layers, policy
from goodfence import source_io as safeio
from goodfence.langs import registry as langs
from goodfence.config import CONFIG_REL, GoodfenceConfig, format_config
from goodfence.layers import LayerInputReadError, LayerSnapshot
from goodfence.model import LayerRule
from tests._kit import git_commit_all, git_init_and_commit, git_run

RULE = LayerRule("boundary", ("python",), ("src/**",), ("private/**",), (), (), True, "Keep internals private.")
CFG = GoodfenceConfig(layer_rules=(RULE,))
CONFIG = format_config(target="main", mode="team", layer_rules=(RULE,))
SOURCE = "src/sub/app.py"


def _put(repo, path, data=b"pass\n"):
    leaf = repo / path
    leaf.parent.mkdir(parents=True, exist_ok=True)
    leaf.write_bytes(data)
    return leaf


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    git_init_and_commit(root, {SOURCE: "pass\n", CONFIG_REL: CONFIG})
    assert cli.cmd_init(root, None) == 0
    git_commit_all(root, "baseline")
    return root


def _fds():
    proc = Path("/proc/self/fd")
    return set(os.listdir(proc)) if proc.is_dir() else None


@pytest.mark.parametrize("change", [
    "add", "delete", "replace", "symlink", "ancestor-symlink", "rename", "same-size", "metadata", "trust",
])
def test_local_check_rejects_post_scan_mutations(repo, monkeypatch, change):
    evaluate = policy._evaluate_worktree_check

    def mutate(**kwargs):
        result = evaluate(**kwargs)
        assert result.fatal_error is None
        leaf = repo / SOURCE
        parent = leaf.parent
        if change == "add":
            _put(repo, "vendor/new.dat")
        elif change == "delete":
            leaf.unlink()
        elif change == "replace":
            _put(repo, "new").replace(leaf)
        elif change == "symlink":
            leaf.unlink()
            leaf.symlink_to("missing")
        elif change in ("ancestor-symlink", "rename"):
            parent.rename(repo / "moved")
            if change == "ancestor-symlink":
                parent.symlink_to(repo / "moved", target_is_directory=True)
        elif change == "same-size":
            old = leaf.stat()
            leaf.write_bytes(b"x=42\n")
            os.utime(leaf, ns=(old.st_atime_ns, old.st_mtime_ns + 1_000_000_000))
            assert leaf.stat().st_size == old.st_size
        elif change == "metadata":
            leaf.chmod(0o755)
        else:
            parent.chmod(0o777)
        return result

    monkeypatch.setattr(policy, "_evaluate_worktree_check", mutate)
    result = policy.evaluate_policy_check(repo, None, target_ref="HEAD")
    assert result.fatal_error and ("modified during check" in result.fatal_error
                                   or "changed during measurement" in result.fatal_error)
    assert not result.findings and not result.meta


@pytest.mark.parametrize("at_pop", [True, False])
@pytest.mark.parametrize("change", ["detach", "remove", "replace", "symlink", "trust", "metadata", "root"])
def test_directory_revalidated_at_pop_and_finalization(tmp_path, monkeypatch, at_pop, change):
    root = tmp_path / "repo"
    leaf = _put(root, SOURCE)
    directory = leaf.parent
    paths = {SOURCE.encode(): ""}
    if at_pop:
        paths[b"z.py"] = ""
        _put(root, "z.py")
    monkeypatch.setattr(git_io, "list_worktree_paths_raw", lambda _: (paths, None))
    original = os.stat

    def mutate(name, *args, **kwargs):
        st = original(name, *args, **kwargs)
        if name == "app.py":
            assert kwargs["dir_fd"] >= 0 and kwargs["follow_symlinks"] is False
            moved = tmp_path / "moved"
            if change == "root":
                root.rename(moved)
                root.mkdir()
            elif change == "trust":
                directory.chmod(0o777)
            elif change == "metadata":
                before = directory.stat()
                os.utime(directory, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
            elif change == "remove":
                leaf.unlink()
                directory.rmdir()
            else:
                directory.rename(moved)
                if change == "replace":
                    directory.mkdir()
                if change == "symlink":
                    directory.symlink_to(moved, target_is_directory=True)
        return st

    before = _fds()
    monkeypatch.setattr(os, "stat", mutate)
    with pytest.raises(LayerInputReadError, match="worktree-listing") as error:
        LayerSnapshot(root, CFG)
    assert error.value.fatal
    assert _fds() == before


def test_rejects_changed_root_even_with_identical_empty_listing(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    snapshot = LayerSnapshot(root, CFG)
    root.rename(tmp_path / "old")
    root.mkdir()
    with pytest.raises(ValueError, match="repository root changed"):
        snapshot.verify()


def test_removed_tracked_parent_and_leaf_are_absent(repo):
    other = _put(repo, "other/file.py")
    git_run(repo, "add", "other")
    other.unlink()
    other.parent.rmdir()
    (repo / SOURCE).unlink()
    snapshot = LayerSnapshot(repo, CFG)
    assert snapshot.all_repo_paths == frozenset()
    snapshot.verify()


def test_prefix_components_and_missing_or_unsafe_inputs(tmp_path):
    root = tmp_path.resolve()
    _put(root, SOURCE)
    (root / "alias").symlink_to("src", target_is_directory=True)
    identity = safeio._identity(root.stat())
    with safeio._layer_listing(root, identity) as inspect:
        for rel in ("", ".", "..", "src//a", "./item", "/absolute", "src/", "a/../x", "bad\\part/a", "bad\\leaf"):
            with pytest.raises(safeio.UnsafePathError):
                inspect(rel)
        with pytest.raises(safeio.UnsafePathError):
            inspect("alias/sub/app.py")
        assert stat.S_ISLNK(inspect("alias").st_mode)
        assert inspect("src/gone/app.py") is None
        assert inspect("src/sub/missing") is None
        assert stat.S_ISREG(inspect(SOURCE).st_mode)


@pytest.mark.parametrize("code", [errno.EMFILE, errno.ENFILE])
@pytest.mark.parametrize("persistent", [False, True])
def test_exhaustion_restarts_from_first_path_or_fails_fatally(tmp_path, monkeypatch, code, persistent):
    paths = ["a/start.py", "b/deep/item.py", "z/end.py"]
    for name in paths:
        _put(tmp_path, name)
    walks, retried = [], []
    child_dir, old_stat = safeio._child_dir, safeio.layer_worktree_stat

    def enumerate_paths(root):
        walks.append(root)
        return dict.fromkeys((p.encode() for p in reversed(paths)), ""), None

    def exhaust(fd, name, **kwargs):
        if name == "deep" and (persistent or len(walks) == 1):
            raise OSError(code, os.strerror(code))
        return child_dir(fd, name, **kwargs)

    def fallback(root, rel):
        retried.append(rel)
        return old_stat(root, rel)

    monkeypatch.setattr(git_io, "list_worktree_paths_raw", enumerate_paths)
    monkeypatch.setattr(safeio, "_child_dir", exhaust)
    monkeypatch.setattr(safeio, "layer_worktree_stat", fallback)
    before = _fds()
    if persistent:
        with pytest.raises(LayerInputReadError, match="worktree-listing") as error:
            LayerSnapshot(tmp_path, CFG)
        assert error.value.fatal and retried == paths[:2]
    else:
        assert LayerSnapshot(tmp_path, CFG).all_repo_paths == set(paths)
        assert retried == paths
    assert len(walks) == 2
    assert _fds() == before


@pytest.mark.parametrize("failure", ["none", "open-validation", "capture", "leaf", "cancel", "pop", "root-check"])
def test_no_descriptor_leak_on_repeated_walks_and_exceptions(tmp_path, monkeypatch, failure):
    leaf = _put(tmp_path, SOURCE)
    directory = safeio._identity(leaf.parent.stat())
    root = safeio._identity(tmp_path.stat())
    original_stat, original_fstat = os.stat, os.fstat
    monkeypatch.setattr(git_io, "list_worktree_paths_raw", lambda _: ({SOURCE.encode(): ""}, None))
    count = 0

    def fstat(fd):
        nonlocal count
        result = original_fstat(fd)
        if safeio._identity(result) == directory:
            count += 1
            if (failure, count) in {("open-validation", 1), ("capture", 2), ("pop", 3)}:
                raise RuntimeError("interrupted")
        if failure == "root-check" and count >= 3 and safeio._identity(result) == root:
            raise RuntimeError("interrupted")
        return result

    def inspect(name, *args, **kwargs):
        if name == leaf.name:
            if failure == "leaf":
                raise OSError(errno.EIO, "interrupted")
            if failure == "cancel":
                raise KeyboardInterrupt("interrupted")
        return original_stat(name, *args, **kwargs)

    monkeypatch.setattr(os, "stat", inspect)
    monkeypatch.setattr(os, "fstat", fstat)
    before = _fds()
    for _ in range(4):
        count = 0
        if failure == "none":
            LayerSnapshot(tmp_path, CFG).verify()
        else:
            with pytest.raises((LayerInputReadError, RuntimeError, KeyboardInterrupt), match="interrupted"):
                LayerSnapshot(tmp_path, CFG)
        assert _fds() == before


def test_nested_trackers_isolate_checks_and_restore_on_exception():
    calls = []
    assert not safeio.track_layer_listing(lambda: calls.append("inactive"))
    with safeio.track_worktree_reads(defer_layer_listing=True) as outer:
        assert safeio.track_layer_listing(lambda: calls.append("outer"))
        with pytest.raises(RuntimeError):
            with safeio.track_worktree_reads() as inner:
                assert not safeio.track_layer_listing(lambda: calls.append("inner"))
                safeio.verify_worktree_reads(inner)
                raise RuntimeError
        assert safeio.track_layer_listing(lambda: calls.append("second"))
        safeio.verify_worktree_reads(outer)
        safeio.verify_worktree_reads(outer)
    assert not safeio.track_layer_listing(lambda: calls.append("after"))
    assert calls == ["inner", "outer", "second", "outer", "second"]


def test_standalone_and_ordinary_trackers_verify_immediately(repo, monkeypatch):
    original = LayerSnapshot._verify_listing
    checks = []

    def record(snapshot):
        checks.append(snapshot)
        original(snapshot)

    monkeypatch.setattr(LayerSnapshot, "_verify_listing", record)
    langs.scan_repository(repo, config=CFG)
    assert len(checks) == 1
    with safeio.track_worktree_reads() as reads:
        langs.scan_repository(repo, config=CFG)
        assert len(checks) == 2
        safeio.verify_worktree_reads(reads)
        assert checks[1:] == [checks[1]] * 2
    with safeio.track_worktree_reads(defer_layer_listing=True) as reads:
        for _ in range(2):
            langs.scan_repository(repo, config=CFG)
        assert len(checks) == 3
        safeio.verify_worktree_reads(reads)
        assert len(checks) == 5 and checks[-2] is not checks[-1]


@pytest.mark.parametrize("args", [
    ("report",), ("report", "--layer-baseline"), ("init",), ("accept",), ("migrate", "--detector", "goodfence/2"),
])
def test_report_and_writers_keep_both_checkpoints(tmp_path, monkeypatch, args):
    root = tmp_path / "repo"
    _put(root, CONFIG_REL, CONFIG.encode())
    _put(root, SOURCE)
    if args[0] != "init":
        assert cli.cmd_init(root, None) == 0
    if args[0] == "migrate":
        for name in ("baseline.toml", "variants.toml"):
            path = root / ".goodfence" / name
            path.write_text(path.read_text().replace("goodfence/2", "goodfence/1"))
    events = []
    register, verify = layers.track_layer_listing, LayerSnapshot._verify_listing

    def track(callback):
        deferred = register(callback)
        events.append(deferred)
        return deferred

    def compare(snapshot):
        events.append("compare")
        verify(snapshot)

    monkeypatch.setattr(layers, "track_layer_listing", track)
    monkeypatch.setattr(LayerSnapshot, "_verify_listing", compare)
    assert cli.main([*args, "--root", str(root)]) == 0
    assert events[:3] == [False, "compare", "compare"]


def test_single_snapshot_check_walks_twice_and_reuses_directory_prefixes(repo, monkeypatch):
    for group in range(8):
        for index in range(24):
            _put(repo, f"data/g{group}/deep/f{index}.txt", b"")
    git_commit_all(repo, "nested fixture")
    listing, original_open, child = LayerSnapshot._list_entries, safeio.open_dir_nofollow, safeio._child_dir
    walks, opens, components = [], [], []
    in_listing = False

    def record(snapshot):
        nonlocal in_listing
        in_listing = True
        try:
            result = listing(snapshot)
            walks.append(len(result))
            return result
        finally:
            in_listing = False

    def opened(*args, **kwargs):
        if in_listing:
            opens.append(args)
        return original_open(*args, **kwargs)

    def component(fd, name, **kwargs):
        opened_fd = child(fd, name, **kwargs)
        if in_listing:
            # An ancestor of the fixture can also be named "data" or "deep".
            components.append(safeio._identity(os.fstat(opened_fd)))
        return opened_fd

    monkeypatch.setattr(LayerSnapshot, "_list_entries", record)
    monkeypatch.setattr(safeio, "open_dir_nofollow", opened)
    monkeypatch.setattr(safeio, "_child_dir", component)
    assert cli.cmd_check(repo, None, target_ref="HEAD") == 0
    assert walks == [193, 193]
    for path in [repo / "data", *(repo / f"data/g{group}/deep" for group in range(8))]:
        assert components.count(safeio._identity(path.stat())) == 2, path
    optimized = len(opens)
    opens.clear()
    walks.clear()
    monkeypatch.setattr(layers, "_layer_listing", lambda root, identity, **kw:
                        safeio._layer_listing(root, identity, per_path=True))
    assert cli.cmd_check(repo, None, target_ref="HEAD") == 0
    assert walks == [193, 193] and len(opens) == sum(walks)
    assert optimized * 10 <= len(opens)


@pytest.mark.parametrize("lang,ext", [
    ("python", "py"), ("cpp", "cpp"), ("csharp", "cs"), ("rust", "rs"), ("jsts", "ts"), ("mobile", "kt"),
])
def test_raw_legacy_views_and_text_only_dispatch(tmp_path, monkeypatch, lang, ext):
    path = "sample." + ext
    clean = "clean." + ext
    git_init_and_commit(tmp_path, {clean: "abc\n"})
    raw = b"\xef\xbb\xbfabc\r\ndef\r\xff"
    _put(tmp_path, path, raw)
    oid = git_commit_all(tmp_path, "original bytes")
    exts, _ = langs.LANG_REGISTRY[lang]
    calls = []

    def observe(files, *, raw_blobs=None):
        calls.append((files, raw_blobs))
        return [], {}, {}, {}, []

    monkeypatch.setitem(langs.LANG_REGISTRY, lang, (exts, observe))
    langs.scan_files({clean: "abc\n"}, [lang])
    assert calls.pop()[1] is None
    langs.scan_repository(tmp_path, [lang])
    langs.scan_repository(tmp_path, [lang], tree_oid=oid)
    policy._scan_for_policy(tmp_path, GoodfenceConfig(), lang, tree_oid=oid)
    assert len(calls) == 3 and calls[1] == calls[2]
    for index, (files, views) in enumerate(calls):
        assert views[clean] == (b"abc\n", "utf8-lf")
        assert views[path][0] == raw
        assert files[path] == ("\ufeffabc\r\ndef\r\ufffd" if index else "\ufeffabc\ndef\n\ufffd")
        assert json.loads(views[path][1])[:3] == ["tree-replace" if index else "worktree-replace", "utf-8", True]


def test_layer_profiles_follow_cookie_strict_and_fallback_views(tmp_path, monkeypatch):
    js = LayerRule("js", ("jsts",), ("src/**",), ("private/**",), (), (), True, "Keep internals private.")
    cfg = GoodfenceConfig(layer_rules=(RULE, js))
    git_init_and_commit(tmp_path, {"src/ok.py": "pass\n"})
    cookie = b"# coding: latin-1\r\nname = '\xe9'\r"
    strict = b"\xef\xbb\xbfexport {}\r"
    fallback = b"# coding: unknown-encoding\npass\n"
    for path, data in (("src/c.py", cookie), ("src/a.ts", strict), ("other/b.py", fallback), ("src/bad.py", fallback)):
        _put(tmp_path, path, data)
    oid = git_commit_all(tmp_path, "different source views")
    calls = {}

    def observe(files, *, raw_blobs, **kwargs):
        for name, text in files.items():
            calls[name] = text, raw_blobs[name]
        return [], {}, {}, {}, []

    for lang in ("python", "jsts"):
        monkeypatch.setitem(langs.LANG_REGISTRY, lang, (langs.LANG_REGISTRY[lang][0], observe))
    for tree in (None, oid):
        calls.clear()
        result = langs.scan_repository(tmp_path, config=cfg, tree_oid=tree)
        assert result.layers.status == "invalid" and "src/bad.py" not in calls
        assert calls["src/ok.py"] == ("pass\n", (b"pass\n", "utf8-lf"))
        for name, raw, text, mode, codec, ok in (
            ("src/c.py", cookie, "# coding: latin-1\nname = 'é'\n", "python-cookie", "iso-8859-1", True),
            ("src/a.ts", strict, "export {}\n", "layer-strict", "utf-8-sig", True),
            ("other/b.py", fallback, fallback.decode(), "tree-replace" if tree else "worktree-replace", "utf-8", False),
        ):
            selected, (original, profile) = calls[name]
            assert (selected, original) == (text, raw)
            assert json.loads(profile)[:3] == [mode, codec, ok]


@pytest.mark.parametrize("change", ["content", "leaf-link", "parent-link", "detach", "root"])
def test_verify_reads_rejects_changes_and_closes_prefixes(tmp_path, monkeypatch, change):
    root = tmp_path / "repo"
    leaf = _put(root, SOURCE)
    seen = {}
    for rel in ("src/sub/b.py", SOURCE):
        safeio._record_worktree_path(seen, _put(root, rel), rel)
    before = _fds()
    safeio.verify_worktree_reads(seen)
    assert _fds() == before
    if change == "content":
        leaf.write_bytes(b"new value")
    elif change == "leaf-link":
        leaf.rename(root / "original")
        leaf.symlink_to(root / "original")
    elif change == "parent-link":
        leaf.parent.rename(root / "original")
        leaf.parent.symlink_to(root / "original", target_is_directory=True)
    else:
        original = os.stat

        def detach(name, *args, **kwargs):
            st = original(name, *args, **kwargs)
            if name == "app.py":
                assert kwargs["dir_fd"] >= 0 and not kwargs["follow_symlinks"]
                directory = root if change == "root" else leaf.parent
                directory.rename(tmp_path / "detached")
                directory.mkdir()
            return st

        monkeypatch.setattr(os, "stat", detach)
    with pytest.raises(ValueError, match="modified during check"):
        safeio.verify_worktree_reads(seen)
    assert _fds() == before


@pytest.mark.parametrize("code", [errno.EMFILE, errno.ENFILE, None])
def test_verify_reads_restarts_or_walks_each_root(tmp_path, monkeypatch, code):
    seen = {}
    for rel in (SOURCE, "a.py"):
        safeio._record_worktree_path(seen, _put(tmp_path, rel), rel)
    if code is None:
        safeio._record_worktree_path(seen, _put(tmp_path / "other", SOURCE), SOURCE)
    opened, retried = [], []
    child, fallback = safeio._child_dir, safeio._legacy_stat

    def exhaust(fd, name, **kwargs):
        if name == "sub" and code and not opened:
            opened.append(name)
            raise OSError(code, os.strerror(code))
        return child(fd, name, **kwargs)

    def record(root, rel):
        retried.append((root, rel))
        return fallback(root, rel)

    monkeypatch.setattr(safeio, "_child_dir", exhaust)
    monkeypatch.setattr(safeio, "_legacy_stat", record)
    before = _fds()
    safeio.verify_worktree_reads(seen)
    expected = [(tmp_path, "a.py"), (tmp_path, SOURCE)]
    if code is None:
        expected.append((tmp_path / "other", SOURCE))
    assert retried == expected
    assert _fds() == before


def test_partial_source_iteration_finalizes_parent_before_yield(repo, monkeypatch):
    snapshot = LayerSnapshot(repo, CFG)
    original = os.stat

    def rebind(name, *args, **kwargs):
        st = original(name, *args, **kwargs)
        if name == "app.py":
            parent = (repo / SOURCE).parent
            parent.rename(repo / "detached")
            parent.mkdir()
        return st

    monkeypatch.setattr(os, "stat", rebind)
    before = _fds()
    with pytest.raises(LayerInputReadError):
        next(snapshot.source_bytes([SOURCE]))
    assert snapshot.fatal_error and _fds() == before


@pytest.mark.parametrize("code", [errno.EMFILE, errno.ENFILE])
@pytest.mark.parametrize("where", ["sub", "app.py"])
def test_r2_source_batch_retries_after_closing_stack(repo, monkeypatch, code, where):
    paths = ["src/a.py", SOURCE]
    _put(repo, paths[0])
    snapshot = LayerSnapshot(repo, CFG)
    original, read = os.open, layers.read_layer_worktree_bytes
    exhausted, retried = [], []
    before = _fds()

    def exhaust(name, *args, **kwargs):
        if name == where and not exhausted:
            exhausted.append(name)
            raise OSError(code, os.strerror(code))
        return original(name, *args, **kwargs)

    def observe(root, path, *args, **kwargs):
        if kwargs["inspect"] is None:
            assert _fds() == before
            retried.append(path)
        return read(root, path, *args, **kwargs)

    monkeypatch.setattr(os, "open", exhaust)
    monkeypatch.setattr(layers, "read_layer_worktree_bytes", observe)
    remaining = snapshot._remaining
    assert list(snapshot.source_bytes(paths)) == [(p, b"pass\n") for p in paths]
    assert retried == paths and snapshot._remaining == remaining - 10
    assert snapshot.fatal_error is None and _fds() == before
    snapshot.verify()


@pytest.mark.parametrize("command", ["check", "report"])
def test_r2_legacy_writable_directory(tmp_path, command):
    config = format_config(target="main", mode="team")
    tmp_path = tmp_path / "repo"
    git_init_and_commit(tmp_path, {SOURCE: "pass\n", CONFIG_REL: config})
    assert cli.cmd_init(tmp_path, None) == 0
    git_commit_all(tmp_path, "baseline")
    strict = LayerSnapshot(tmp_path, CFG)
    assert list(strict.source_bytes([SOURCE]))
    (tmp_path / SOURCE).parent.chmod(0o777)
    with pytest.raises(ValueError):
        strict.verify()
    assert cli.main([command, "--root", str(tmp_path)]) == 0
    snapshot = LayerSnapshot(tmp_path, CFG)
    assert snapshot.blocked[SOURCE] == "unsafe-ancestor"


@pytest.mark.parametrize("mode", [0o751, 0o111])
def test_r2_legacy_traverse_only_ancestor(tmp_path, mode, monkeypatch):
    parent = tmp_path / "ancestor"
    root = parent / "repo"
    _put(root, SOURCE)
    original = os.open

    def traverse(name, *args, **kwargs):
        if name == "ancestor":  # Also simulate an unprivileged visitor on root-run CI.
            raise PermissionError(errno.EACCES, "traverse only")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(os, "open", traverse)
    parent.chmod(mode)
    try:
        assert cli.main(["report", "--root", str(root)]) == 0
    finally:
        parent.chmod(0o755)


def test_r2_legacy_searchable_root(tmp_path):
    seen = {}
    root = tmp_path / "repo"
    leaf = _put(root, SOURCE)
    safeio._record_worktree_path(seen, leaf, SOURCE)
    root.chmod(0o111)
    try:
        safeio.verify_worktree_reads(seen)
        leaf.write_bytes(b"edited")
        with pytest.raises(ValueError, match="modified during check"):
            safeio.verify_worktree_reads(seen)
    finally:
        root.chmod(0o755)


def test_r2_skip_prefilter_tracks_token_verbs():
    from goodfence import ratchet

    for verb in ratchet._JSTS_SKIP_CALLS:
        assert ratchet._scan_jsts_skips(f"{verb}('case', fn)")
    for verb in ratchet._JSTS_SKIP_MEMBERS:
        assert ratchet._scan_jsts_skips(f"it./* marker */ {verb}('case', fn)")


def test_r2_config_size():
    root = Path(__file__).resolve().parents[1]
    assert len((root / "src/goodfence/config.py").read_bytes().splitlines()) <= 438


def test_r2_documented_symbols():
    import re

    root = Path(__file__).resolve().parents[1]
    doc = (root / "docs/THREAT_MODEL.md").read_text()
    for row in doc.splitlines():
        for path, line, symbol in re.findall(r"`(src/[\w/]+\.py)?:(\d+)(?:-\d+)?`(?: \(`(\w+)`\))?", row):
            if path:
                lines = (root / path).read_text().splitlines()
            if symbol:
                assert symbol in lines[int(line) - 1], (row, symbol)


@pytest.mark.parametrize("name", ["docs/BENCHMARK.md", "CHANGELOG.md", "docs/ARCHITECTURE.md"])
def test_r2_scanner_coverage_notes(name):
    doc = (Path(__file__).resolve().parents[1] / name).read_text()
    if name == "docs/ARCHITECTURE.md":
        assert "Unicode whitespace" in doc and "brace depth" in doc
    else:
        assert "-Wunicode-whitespace" in doc and "-MMD" in doc and "-std=c++20" in doc
        if name == "docs/BENCHMARK.md":
            assert "five empirical evaluations" in doc
