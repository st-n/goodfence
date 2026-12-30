"""Strict layer snapshots, frontend dispatch, and candidate set evaluation."""

from __future__ import annotations

import bisect
import errno
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from types import ModuleType

import pytest

from goodfence import git_io, layers
from goodfence import source_io as safeio
from goodfence.langs import registry as langs
from goodfence.config import GoodfenceConfig, parse_config
from goodfence.layers import (
    LAYER_RULE_FORBIDDEN,
    LAYER_RULE_INTEGRITY,
    LAYER_RULE_STALE,
    LAYER_RULE_UNRESOLVED,
    LayerCollector,
    LayerInputReadError,
    LayerSnapshot,
    evaluate_layers,
    layer_stale_keys,
    normalize_layer_text,
    transport_layer_key,
)
from goodfence.model import (
    LayerCandidate, LayerInputError, LayerKey, LayerRef, LayerRule, LayerSite, ManifestIndex,
)
from goodfence.ratchet import scan_diff_test_skips

EMPTY = ManifestIndex({}, (), {}, {}, (), {})


def put(repo, rel, raw):
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.PIPE).decode().strip()


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "core.autocrlf", "false")
    return tmp_path


def tree(repo):
    git(repo, "add", "-A")
    return git(repo, "write-tree")


def tree_with_raw_name(repo, rel):
    """Write the worktree tree plus an empty blob at a raw byte path the filesystem refused to create."""
    env = {**os.environ, "GIT_INDEX_FILE": str(repo / ".git" / "raw-name-index")}

    def run(*args):
        return subprocess.run(["git", "-C", str(repo), *args], input=b"", env=env, check=True,
                              capture_output=True).stdout.decode().strip()

    run("read-tree", tree(repo))
    blob = run("hash-object", "-w", "--stdin")
    run("update-index", "--add", "--cacheinfo", b"100644," + blob.encode() + b"," + rel)
    return run("write-tree")


def rule(**changes):
    base = LayerRule("boundary", ("python",), ("src/**",), ("private/**",), (), (), True, "Keep modules independent.")
    return replace(base, **changes)


def path(target):
    return LayerCandidate("path", target, "path", target)


def external(target):
    return LayerCandidate("external", target, "external", target)


def ref(*candidates, source="src/sample.py", line=2, offset=12, form="py-import", operand="private.api",
        lang="python", is_dev=False, provenance="import"):
    return LayerRef(lang, source, LayerSite(source, line, offset, form, provenance), operand, candidates, is_dev)


def install_scanner(monkeypatch, lang, callback):
    def scan(files, *, layer_sink=None, manifest_index=None, raw_blobs=None):
        callback(files, layer_sink, manifest_index)
        return [], {}, {}, {}, []

    monkeypatch.setitem(langs.LANG_REGISTRY, lang, (langs.LANG_REGISTRY[lang][0], scan))


def test_tree_and_worktree_share_physical_offsets_and_keep_raw_cr(repo, monkeypatch):
    src = "src/sample.py"
    raw = b"\xef\xbb\xbf# \xc3\xa9\r\nimport a; import b\rimport c\n"
    put(repo, src, raw)
    rev = tree(repo)
    cfg = GoodfenceConfig(languages=("python",), layer_rules=(rule(),))

    def scan(files, sink, index):
        assert index is EMPTY
        text = files[src]
        assert text == "# é\nimport a; import b\nimport c\n"
        for name in ("a", "b", "c"):
            offset = text.index("import " + name)
            sink.record(ref(path("private/" + name + ".py"), offset=offset, line=text.count("\n", 0, offset) + 1,
                            operand=name, source=src))

    install_scanner(monkeypatch, "python", scan)
    work = langs.scan_repository(repo, config=cfg, manifest_index=EMPTY)
    committed = langs.scan_repository(repo, config=cfg, tree_oid=rev, manifest_index=EMPTY)
    assert work.layers == committed.layers
    assert work.file_line_counts == committed.file_line_counts == {src: 3}
    physical = [item.sites[0] for item in work.layers.edge_records.values()]
    assert [(site.offset, site.line) for site in physical] == [(4, 2), (14, 2), (23, 3)]

    text, starts = normalize_layer_text(raw)
    assert starts == [0, 4, 23, len(text)]
    assert [bisect.bisect_right(starts, site.offset) for site in physical] == [2, 2, 3]
    for oid in (None, rev):
        snapshot = LayerSnapshot(repo, cfg, tree_oid=oid)
        assert dict(snapshot.source_bytes([src])) == {src: raw}
    assert [f.rule for f in scan_diff_test_skips({}, head_sources={src: raw})] == ["goodfence-bare-cr"]


def test_python_cookie_uses_first_two_physical_lines(repo, monkeypatch):
    raw = b"#!/usr/bin/env python\r# coding: latin-1\rmessage = '\xe9'\n"
    put(repo, "src/sample.py", raw)
    rev = tree(repo)

    def scan(files, sink, index):
        assert files["src/sample.py"] == "#!/usr/bin/env python\n# coding: latin-1\nmessage = 'é'\n"

    install_scanner(monkeypatch, "python", scan)
    for oid in (None, rev):
        snap = langs.scan_repository(repo, config=GoodfenceConfig(layer_rules=(rule(),)), tree_oid=oid,
                                     manifest_index=EMPTY)
        assert snap.layers.status == "complete"


def test_excluded_destinations_are_listed_and_measured_without_scanning_them(repo, monkeypatch):
    paths = {
        "src/sample.py": b"import a\n",
        "vendor/private/a.py": b"\xff",
        "generated/file.py": b"\xff",
        "thirdparty/file.py": b"\xff",
        "ops/deferred.cpp": b"// C++",
        ".goodfence/extra.py": b"\xff",
        "private/file.py": b"",
    }
    for name, raw in paths.items():
        put(repo, name, raw)
    rev = tree(repo)
    cfg = GoodfenceConfig(
        languages=("python", "cpp"), generated_globs=("generated/**",), vendor_globs=("thirdparty/**",),
        layer_rules=(rule(from_globs=("src/**", "ops/**")),
                     rule(id="vendor", to_globs=("vendor/private/**",), from_globs=("src/**", "missing/**"))),
    )

    def scan(files, sink, _):
        assert set(files) == {"src/sample.py", "private/file.py"}
        sink.record(ref(path("vendor/private/a.py")))

    install_scanner(monkeypatch, "python", scan)
    for oid in (None, rev):
        snapshot = LayerSnapshot(repo, cfg, tree_oid=oid)
        assert snapshot.all_repo_paths == frozenset(paths) - {".goodfence/extra.py"}
        assert snapshot.eligible_paths == {"src/sample.py", "ops/deferred.cpp", "private/file.py"}
        report = langs.scan_repository(repo, config=cfg, tree_oid=oid, manifest_index=EMPTY).layers
        assert report.status == "complete"
        outside, denied = report.rule_reports
        assert outside.excluded_owners == ("vendor/private/a.py",)
        assert outside.owners_seen == (("excluded_path", "vendor/private/a.py"),)
        assert outside.uncovered_files == ("ops/deferred.cpp",)
        assert outside.unmatched_selectors == ("ops/**",)
        assert denied.unmatched_selectors == ("missing/**",)
        assert denied.excluded_owners == ()
        assert denied.edges[0].key.target == "vendor/private/a.py"


def test_non_git_listing_includes_excluded_files_and_no_symlink_descendants(tmp_path, monkeypatch):
    monkeypatch.setattr(git_io, "discover_git_toplevel", lambda _: (None, None))
    put(tmp_path, "vendor/private/deep/a.py", b"")
    (tmp_path / "outside").symlink_to(tmp_path / "vendor", target_is_directory=True)
    snapshot = LayerSnapshot(tmp_path, GoodfenceConfig())
    assert snapshot.all_repo_paths == {"vendor/private/deep/a.py"}
    assert not snapshot.eligible_paths
    with pytest.raises(LayerInputReadError, match="symlink"):
        snapshot.read_bytes("outside/private/deep/a.py")


@pytest.mark.parametrize("name,raw,cause", [
    ("src/bad.py", b"# coding: utf-8\n\xff", "python-decode"),
    ("src/bad.py", b"\xef\xbb\xbf# coding: latin-1\n", "python-decode"),
    ("src/bad.py", b"nul\x00byte\n", "nul-byte"),
])
def test_required_source_decode_errors_are_integrity_findings(repo, name, raw, cause):
    put(repo, name, raw)
    rev = tree(repo)
    for oid in (None, rev):
        snap = langs.scan_repository(repo, config=GoodfenceConfig(layer_rules=(rule(),)), tree_oid=oid,
                                     manifest_index=EMPTY)
        assert snap.layers.status == "invalid"
        finding, = evaluate_layers(snap.layers, frozenset({LayerKey("boundary", "python", name, "path", "private/x.py")}))
        assert (finding.rule, finding.file, finding.line, finding.actual) == (LAYER_RULE_INTEGRITY, name, 1, cause)
        assert "file-level" in finding.detail
        assert finding.symbol == finding.anchor


def test_unsafe_paths_and_symlinks_fail_before_metadata_content_is_read(repo, monkeypatch):
    install_scanner(monkeypatch, "python", lambda *args: None)
    put(repo, "actual/value.py", b"")
    (repo / "src").mkdir()
    (repo / "src/link.py").symlink_to("../actual/value.py")
    (repo / "src/parent").symlink_to("../actual", target_is_directory=True)
    put(repo, "src/path\\name.py", b"")
    for oid in (None, tree(repo)):
        with pytest.raises(LayerInputReadError, match="nonportable Git path"):
            LayerSnapshot(repo, GoodfenceConfig(), tree_oid=oid)
    (repo / "src/path\\name.py").unlink()
    try:
        os.close(os.open(os.fsencode(repo) + b"/src/\xff.py", os.O_WRONLY | os.O_CREAT, 0o600))
        raw_names = True
    except OSError as exc:  # APFS rejects non-UTF-8 names (EILSEQ); the Git tree still carries one below.
        if exc.errno not in (errno.EILSEQ, errno.EINVAL):
            raise
        raw_names = False
    rev = tree(repo) if raw_names else tree_with_raw_name(repo, b"src/\xff.py")
    cfg = GoodfenceConfig(layer_rules=(rule(),), languages=("python",))
    for oid in (None, rev):
        snapshot = LayerSnapshot(repo, cfg, tree_oid=oid)
        for name, cause in (("../outside", "unsafe-path"), ("src/link.py", "symlink"),
                            ("src/parent/value.py", "symlink"), ("missing.json", "missing-input")):
            with pytest.raises(LayerInputReadError) as error:
                snapshot.read_bytes(name)
            assert error.value.cause == cause
        snap = langs.scan_repository(repo, config=cfg, tree_oid=oid, manifest_index=EMPTY)
        assert snap.layers.status == "invalid"
        expected = {"symlink", "path-encoding"} if raw_names or oid else {"symlink"}
        assert {err.cause for err in snap.layers.input_errors} == expected


def test_gitlink_and_worktree_symlink_ancestor_are_integrity_errors(repo, monkeypatch):
    install_scanner(monkeypatch, "python", lambda *args: None)
    put(repo, "src/ancestor/inside.py", b"")
    git(repo, "add", "-A")
    (repo / "src/ancestor/inside.py").unlink()
    (repo / "src/ancestor").rmdir()
    put(repo, "elsewhere/inside.py", b"")
    (repo / "src/ancestor").symlink_to("../elsewhere", target_is_directory=True)
    cfg = GoodfenceConfig(layer_rules=(rule(),), languages=("python",))
    snap = langs.scan_repository(repo, config=cfg, manifest_index=EMPTY)
    assert "unsafe-ancestor" in {err.cause for err in snap.layers.input_errors}

    git(repo, "rm", "--cached", "-r", "-f", "src")
    commit = git(repo, "-c", "user.name=User", "-c", "user.email=u@example.org", "commit-tree",
                 git(repo, "write-tree"), "-m", "fixture")
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{commit},src/submodule")
    snap = langs.scan_repository(repo, config=cfg, tree_oid=git(repo, "write-tree"), manifest_index=EMPTY)
    assert any(err.cause == "gitlink" for err in snap.layers.input_errors)


@pytest.mark.parametrize("raw,cause", [(b"\xff", "invalid-utf8"), (b"a\x00b", "nul-byte")])
def test_manifest_raw_byte_validation(repo, raw, cause):
    put(repo, "tsconfig.json", raw)
    rev = tree(repo)
    for oid in (None, rev):
        reader = LayerSnapshot(repo, GoodfenceConfig(), tree_oid=oid)
        with pytest.raises(LayerInputReadError) as error:
            reader.read_bytes("tsconfig.json")
        assert error.value.cause == cause
        assert not error.value.fatal


def test_symlinked_resolution_manifest_is_relevant_to_guarded_importers(repo, monkeypatch):
    install_scanner(monkeypatch, "jsts", lambda *args: None)
    put(repo, "src/example.ts", b'import "alias";\n')
    put(repo, "config.json", b"{}")
    (repo / "tsconfig.json").symlink_to("config.json")
    rev = tree(repo)
    cfg = GoodfenceConfig(layer_rules=(rule(langs=("jsts",)),))
    for oid in (None, rev):
        measurement = langs.scan_repository(repo, config=cfg, tree_oid=oid, manifest_index=EMPTY).layers
        error, = measurement.input_errors
        assert (error.input_path, error.cause) == ("tsconfig.json", "symlink")


def test_duplicate_blobs_count_per_consumed_path_in_both_modes(repo, monkeypatch):
    raw = b"12345678"
    put(repo, "src/a.rs", raw)
    put(repo, "src/b.rs", raw)
    rev = tree(repo)
    assert len({item[2] for item in git_io.list_tree_entries_raw(repo, rev)[0].values()}) == 1
    for oid in (None, rev):
        monkeypatch.setattr(git_io, "_MAX_SOURCE", 2 * len(raw))
        reader = LayerSnapshot(repo, GoodfenceConfig(), tree_oid=oid)
        assert len(dict(reader.source_bytes(["src/a.rs", "src/b.rs"]))) == 2
        assert reader.file_reads == {"src/a.rs": len(raw), "src/b.rs": len(raw)}
        assert reader.read_bytes("src/a.rs") == raw
        monkeypatch.setattr(git_io, "_MAX_SOURCE", 2 * len(raw) - 1)
        reader = LayerSnapshot(repo, GoodfenceConfig(), tree_oid=oid)
        with pytest.raises(LayerInputReadError, match="source-byte-limit") as error:
            dict(reader.source_bytes(["src/a.rs", "src/b.rs"]))
        assert error.value.fatal
        with pytest.raises(LayerInputReadError, match="source-byte-limit"):
            reader.verify()


def test_manifest_and_source_share_a_single_byte_budget(repo, monkeypatch):
    put(repo, "tsconfig.json", b'{"x":1}')
    put(repo, "src/a.ts", b"import a")
    rev = tree(repo)
    monkeypatch.setattr(git_io, "_MAX_SOURCE", 14)
    for oid in (None, rev):
        reader = LayerSnapshot(repo, GoodfenceConfig(), tree_oid=oid)
        assert reader.read_bytes("tsconfig.json") == b'{"x":1}'
        with pytest.raises(LayerInputReadError, match="source-byte-limit"):
            dict(reader.source_bytes(["src/a.ts"]))
        monkeypatch.setattr(layers, "MAX_MANIFEST_BYTES", 6)
        reader = LayerSnapshot(repo, GoodfenceConfig(), tree_oid=oid)
        with pytest.raises(LayerInputReadError, match="manifest-byte-limit"):
            reader.read_bytes("tsconfig.json")
        with pytest.raises(LayerInputReadError, match="manifest-byte-limit"):
            reader.verify()
        monkeypatch.setattr(layers, "MAX_MANIFEST_BYTES", 1024**2)


def test_entry_limit_is_fatal_in_tree_and_worktree(repo, monkeypatch):
    put(repo, "src/a.rs", b"")
    put(repo, "src/b.rs", b"")
    rev = tree(repo)
    monkeypatch.setattr(git_io, "_MAX_ENTRIES", 1)
    for oid in (None, rev):
        with pytest.raises(LayerInputReadError, match="1 entries") as error:
            LayerSnapshot(repo, GoodfenceConfig(), tree_oid=oid)
        assert error.value.fatal


def test_changed_during_descriptor_read_aborts_without_retry(repo, monkeypatch):
    target = put(repo, "src/sample.py", b"before")
    snapshot = LayerSnapshot(repo, GoodfenceConfig())
    fstat = os.fstat
    calls = 0

    def mutating_fstat(fd):
        nonlocal calls
        st = fstat(fd)
        if st.st_ino == target.stat().st_ino and st.st_dev == target.stat().st_dev:
            calls += 1
            if calls == 2:
                target.write_bytes(b"changed after read")
                return fstat(fd)
        return st

    monkeypatch.setattr(safeio.os, "fstat", mutating_fstat)
    with pytest.raises(LayerInputReadError, match="changed-during-read") as error:
        dict(snapshot.source_bytes(["src/sample.py"]))
    assert error.value.fatal and calls == 2


@pytest.mark.parametrize("change", ["listing", "content", "metadata"])
def test_worktree_revalidates_listing_and_read_identities_at_commit(repo, change):
    source = put(repo, "src/sample.py", b"")
    manifest = put(repo, "tsconfig.json", b"{}")
    with safeio.track_worktree_reads() as seen:
        snapshot = LayerSnapshot(repo, GoodfenceConfig())
        assert snapshot.read_bytes("tsconfig.json") == b"{}"
        assert dict(snapshot.source_bytes(["src/sample.py"])) == {"src/sample.py": b""}
        snapshot.verify()
        if change == "listing":
            put(repo, "vendor/new.ts", b"")
        else:
            (source if change == "content" else manifest).write_bytes(b"new")
        with pytest.raises(ValueError, match="changed during measurement|modified during check"):
            safeio.verify_worktree_reads(seen)


def test_manifest_only_dispatch_and_lazy_metadata_seam(repo, monkeypatch):
    put(repo, "Cargo.toml", b"[dependencies]\r\nexternal = '1'\r\n")
    put(repo, "vendor/unused.dat", b"")
    rev = tree(repo)
    rust = rule(langs=("rust",), from_globs=("Cargo.toml",), to_globs=(), to_external=("external",))
    cfg = GoodfenceConfig(languages=("rust",), layer_rules=(rust,))
    module = ModuleType("goodfence.langs._manifests")
    observations = []

    def build_manifest_index(listing, read_bytes, scoped_rules):
        assert listing == {"Cargo.toml", "vendor/unused.dat"}
        assert scoped_rules == (rust,)
        raw = read_bytes("Cargo.toml")
        assert raw == b"[dependencies]\r\nexternal = '1'\r\n"
        observations.append(raw)
        return ManifestIndex({"Cargo.toml": {}}, (), {}, {}, (), {"Cargo.toml": len(raw)})

    def scan(files, sink, index):
        assert files == {"Cargo.toml": "[dependencies]\nexternal = '1'\n"}
        assert list(index.rust_packages) == ["Cargo.toml"]
        sink.record(ref(external("external"), lang="rust", form="cargo-dep", source="Cargo.toml", line=2,
                        operand="external", offset=len("[dependencies]\n")))

    module.build_manifest_index = build_manifest_index
    monkeypatch.setitem(sys.modules, module.__name__, module)
    install_scanner(monkeypatch, "rust", scan)
    for oid in (None, rev):
        measurement = langs.scan_repository(repo, config=cfg, tree_oid=oid).layers
        finding, = evaluate_layers(measurement, frozenset())
        assert (finding.rule, finding.file, finding.line) == (LAYER_RULE_FORBIDDEN, "Cargo.toml", 2)
        assert measurement.rule_reports[0].source_count == 1
    assert len(observations) == 2


def test_manifest_builder_cannot_swallow_fatal_raw_read_error(repo, monkeypatch):
    put(repo, "Cargo.toml", b"[dependencies]\n")
    cfg = GoodfenceConfig(layer_rules=(rule(langs=("rust",)),))
    module = ModuleType("goodfence.langs._manifests")

    def build(listing, read_bytes, included):
        with pytest.raises(LayerInputReadError):
            read_bytes("Cargo.toml")
        return EMPTY

    module.build_manifest_index = build
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(layers, "MAX_MANIFEST_BYTES", 2)
    with pytest.raises(ValueError, match="manifest-byte-limit") as error:
        langs.scan_repository(repo, config=cfg)
    assert isinstance(error.value.__cause__, LayerInputReadError)


def test_feature_off_scan_never_allocates_a_layer_snapshot(repo, monkeypatch):
    put(repo, "src/a.py", b"import sys\n")

    def unexpected(*args, **kwargs):
        pytest.fail("feature-off scan allocated layer state")

    monkeypatch.setattr(layers, "LayerSnapshot", unexpected)
    monkeypatch.setattr(layers, "LayerCollector", unexpected)
    monkeypatch.setattr(langs, "_manifest_index", unexpected)
    assert langs.scan_repository(repo).layers is None
    assert langs.scan_files({"src/a.py": "import sys\n"}).layers is None


def test_candidate_resolution_all_in_all_out_mixed_unknown_and_exact_edges():
    collector = LayerCollector([rule(except_from=("src/internal/**",))])
    denied = (path("private/a.py"), path("private/b.py"))
    unknown = LayerCandidate("unresolved", "", "unknown_external", "")
    collector.record(ref(*denied, offset=10, line=1))
    collector.record(ref(*denied, offset=20, line=1))
    collector.record(ref(*denied, offset=20, line=1))
    collector.record(ref(external("lib"), offset=30))
    collector.record(ref(*denied[:1], offset=40, operand="mixed"))
    collector.record(ref(path("outside/a.py"), offset=40, operand="mixed"))
    collector.record(ref(unknown, offset=50, operand="outside"))
    collector.record(ref(offset=60, operand=".missing"))
    collector.record(ref(*denied, source="src/internal/adapter.py"))
    measured = collector.finish()
    report, = measured.rule_reports
    assert (report.source_count, report.reference_count, report.unresolved_reference_count) == (1, 6, 2)
    assert report.owners_seen == (("external", "lib"), ("path", "outside/a.py"),
                                  ("path", "private/a.py"), ("path", "private/b.py"))
    assert {edge.target for edge in measured.edges} == {
        "private/a.py", "private/b.py", '["py-import","mixed"]', '["py-import",".missing"]',
    }
    for edge in measured.edge_records.values():
        if edge.key.kind == "path":
            assert [site.offset for site in edge.sites] == [10, 20]
            assert "possible owners" in edge.evidence
    assert measured is collector.finish()


def test_rules_apply_independently_and_dev_false_excludes_only_dev():
    policy = rule(langs=("rust",), from_globs=("**",), to_globs=(), to_external=("a",), dev=False)
    collector = LayerCollector([policy, replace(policy, id="also", dev=True)])
    for offset, is_dev, is_build in ((0, False, False), (10, False, True), (20, True, False)):
        fact = ref(external("a"), lang="rust", source="Cargo.toml", form="cargo-dep", offset=offset, is_dev=is_dev)
        collector.record(replace(fact, is_build=is_build))
    reports = {report.id: report for report in collector.finish().rule_reports}
    assert reports["boundary"].reference_count == 2
    assert reports["also"].reference_count == 3
    assert [site.offset for site in reports["boundary"].edges[0].sites] == [0, 10]
    assert [site.offset for site in reports["also"].edges[0].sites] == [0, 10, 20]


def test_python_external_rule_uses_absolute_import_spelling_even_for_local_shims():
    policy = rule(to_globs=(), to_external=("fastapi",))
    collector = LayerCollector([policy])
    shim = path("src/fastapi/__init__.py")
    collector.record(ref(shim, operand="fastapi.routing", provenance="python-import-name"))
    collector.record(ref(shim, offset=25, form="py-from", operand=".fastapi"))
    local_missing = LayerCandidate("unresolved", "", "local_unknown_path", "")
    collector.record(ref(local_missing, offset=40, form="py-from", operand=".fastapi"))
    collector.record(ref(shim, offset=55, form="py-load", operand='["importlib.import_module","fastapi"]',
                         provenance="python-import-name"))
    measurement = collector.finish()
    key, = measurement.edges
    assert (key.kind, key.target) == ("external", "fastapi")
    assert [site.offset for site in measurement.edge_records[key].sites] == [12, 55]


def test_frontend_cap_is_fatal_and_syntax_errors_are_scoped():
    policy = rule()
    elsewhere = rule(id="elsewhere", from_globs=("ops/**",))
    collector = LayerCollector([policy, elsewhere])
    collector.record_error(LayerInputError("", "python", "src/sample.py", "python-syntax", 5))
    assert [err.rule_id for err in collector.finish().input_errors] == ["boundary"]
    collector = LayerCollector([policy])
    with pytest.raises(LayerInputReadError, match="manifest-depth-cap") as error:
        collector.record_error(LayerInputError("", "python", "src/sample.py", "manifest-depth-cap"))
    assert error.value.fatal


def test_finding_identity_stale_line_and_exact_waiver_expiry():
    collector = LayerCollector([rule(waivable=True)])
    collector.record(ref(path("private/a.py"), offset=25, line=5))
    collector.record(ref(path("private/a.py"), offset=2, line=1))
    collector.record(ref(operand="computed", offset=3, line=1))
    measured = collector.finish()
    a = LayerKey("boundary", "python", "src/sample.py", "path", "private/a.py")
    old = replace(a, target="private/old.py")
    waiver = {"id": "W-1", "rule": LAYER_RULE_FORBIDDEN, "symbol": a.canonical_json(), "reason": "Transition",
              "expires": "2027-01-03"}
    findings = evaluate_layers(measured, frozenset({old}), baseline_line_map={old: 11})
    assert [(f.rule, f.line) for f in findings] == [(LAYER_RULE_STALE, 11), (LAYER_RULE_FORBIDDEN, 1), (LAYER_RULE_UNRESOLVED, 1)]
    assert findings[1].anchor == findings[1].symbol == a.canonical_json()
    assert "goodfence accept" in findings[0].detail
    assert layer_stale_keys(measured, frozenset({old})) == (old,)
    assert [f.rule for f in evaluate_layers(measured, frozenset({old}), waivers=[waiver], as_of="2027-01-03",
                                            include_policy_state=False)] == [LAYER_RULE_UNRESOLVED]
    expired = evaluate_layers(measured, frozenset(), waivers=[waiver], as_of="2027-01-04")
    assert {f.rule for f in expired} == {LAYER_RULE_FORBIDDEN, LAYER_RULE_UNRESOLVED, "goodfence-waiver-expired"}
    wrong_source = waiver | {"symbol": replace(a, source="src/other.py").canonical_json()}
    unmatched = evaluate_layers(measured, frozenset(), waivers=[wrong_source], as_of="2027-01-01")
    assert {f.rule for f in unmatched} == {LAYER_RULE_FORBIDDEN, LAYER_RULE_UNRESOLVED, "goodfence-waiver-unused"}


def test_partial_coverage_and_integrity_take_precedence_over_stale():
    config, err = parse_config('languages = ["python","rust"]\n')
    assert err is None
    mixed = rule(langs=("python", "rust"))
    omitted = rule(id="rust-only", langs=("rust",))
    cfg = replace(config, layer_rules=(mixed, omitted))
    measurement = langs.scan_files({}, ["python"], config=cfg, manifest_index=EMPTY).layers
    assert measurement.status == "partial"
    assert measurement.omitted_rules == ("boundary", "rust-only")
    debt = frozenset({LayerKey("boundary", "python", "src/sample.py", "path", "private/a.py")})
    assert not evaluate_layers(measurement, debt)
    err = LayerInputError("", "python", "src/sample.py", "python-syntax", 7, "Repair invalid syntax.")
    sink = LayerCollector([mixed, omitted], active_langs=["python"])
    sink.record_error(err)
    invalid = sink.finish()
    assert invalid.status == "invalid"
    found, = evaluate_layers(invalid, debt, include_policy_state=False)
    assert (found.rule, found.line, found.actual) == (LAYER_RULE_INTEGRITY, 7, "python-syntax")


def test_transport_is_simultaneous_and_only_transports_path_endpoints():
    original = LayerKey("boundary", "python", "a", "path", "b")
    pairs = {"a": "b", "b": "c", "boundary": "other"}
    assert transport_layer_key(original, pairs) == replace(original, source="b", target="c")
    for kind in ("external", "unresolved"):
        key = replace(original, kind=kind)
        assert transport_layer_key(key, pairs) == replace(key, source="b")


def test_measurement_caps_fail_without_truncating_identity(monkeypatch):
    policy = rule()
    sink = LayerCollector([policy])
    with pytest.raises(LayerInputReadError, match="candidate-limit"):
        sink.record(ref(*(path(f"private/{i}.py") for i in range(257))))
    with pytest.raises(LayerInputReadError, match="candidate-limit"):
        sink.finish()
    sink = LayerCollector([policy])
    with pytest.raises(LayerInputReadError, match="operand-byte-limit"):
        sink.record(ref(operand="é" * 4097))
    sink = LayerCollector([policy])
    monkeypatch.setattr(layers, "_MAX_EDGE_SITES", 1)
    sink.record(ref(path("private/a.py"), path("private/b.py")))
    for _ in range(2):
        with pytest.raises(LayerInputReadError, match="edge-site-limit"):
            sink.finish()
