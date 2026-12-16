"""The key records the effective view and extraction mode, without a pathname."""

from dataclasses import replace
from hashlib import sha256
import json
import sys

import pytest

from goodfence import blob_facts as blobs
from goodfence.agent.safeio import LayerInputReadError
from goodfence.layers import decode_layer_source

CONTEXT = blobs.BlobKeyContext("python", ".PY", "python", "production", "utf8-lf", "a" * 64)


def key(raw, **changes):
    return blobs.compute_blob_cache_key(replace(CONTEXT, **changes), raw)


def legacy(raw, tree, path, strict_ok=True):
    views = {}
    blobs.decode_legacy_source(raw, path, tree=tree, raw_blobs=views, strict_ok=strict_ok)
    data, profile = views[path]
    return key(data, decode_profile=profile)


def test_exact_identity_and_runtime(monkeypatch):
    raw = b"pass\n"
    identity = [
        "GFB1", "a" * 64, sys.implementation.name, list(sys.version_info[:2]), sys.get_int_max_str_digits(),
        "python", ".py", "python", "production", "utf8-lf", len(raw), sha256(raw).hexdigest(),
    ]
    expected = sha256(json.dumps(identity, separators=(",", ":")).encode()).digest()
    assert key(raw) == key(raw, extension=".py") == expected
    assert key(raw, checker_build_sha256=None) is None
    variants = {key(raw, **{name: value}) for name, value in (
        ("language", "mobile"), ("dialect", "kotlin"), ("extension", ".pyi"),
        ("extraction_profile", "guarded"), ("checker_build_sha256", "b" * 64),
    )}
    with monkeypatch.context() as patch:
        patch.setattr(sys, "version_info", (3, 99))
        variants.add(key(raw))
    with monkeypatch.context() as patch:
        patch.setattr(sys, "get_int_max_str_digits", lambda: 999999)
        variants.add(key(raw))
    assert len(variants) == 7 and expected not in variants


@pytest.mark.parametrize("raw", [b"pass\r", b"pass\r\n", b"\xef\xbb\xbfpass\n", b"\xff"])
def test_tree_worktree_renames_and_fallback(raw):
    lf = b"pass\n"
    assert legacy(lf, True, "a.py") == legacy(lf, False, "dir/b.py") == key(lf)
    assert legacy(lf, False, "a.py", strict_ok=False) != key(lf)
    assert legacy(raw, True, "a.py") != legacy(raw, False, "a.py")
    assert legacy(raw, True, "a.py") == legacy(raw, True, "b.py") != key(lf)


def test_cookie_decode_and_rejected_strict_view():
    raw = b"# coding: latin-1\r\nvalue = '\xe9'\r"
    views = {}
    text = decode_layer_source(raw, "python", "a.py", raw_blobs=views)
    assert text == "# coding: latin-1\nvalue = 'é'\n"
    data, profile = views["a.py"]
    assert json.loads(profile)[:3] == ["python-cookie", "iso-8859-1", True]
    assert data == raw and key(data, decode_profile=profile) != legacy(raw, True, "a.py")
    with pytest.raises(LayerInputReadError):
        decode_layer_source(raw, "rust", "x.rs", raw_blobs=views)
    assert "x.rs" not in views


def test_build_digest_changes_with_runtime_source(tmp_path, monkeypatch):
    init = tmp_path / "__init__.py"
    init.write_text("x = 1")
    (tmp_path / "blob_facts.py").write_text("pass")
    monkeypatch.setattr(blobs, "__file__", str(tmp_path / "blob_facts.py"))
    digest = blobs.compute_checker_build_sha256.__wrapped__
    first = digest()
    assert first
    init.write_text("x = 2")
    assert digest() != first
    init.unlink()
    assert digest() is None
