"""Permanent K13 zero-network import gate across all shipped `src/goodfence/` modules."""

from __future__ import annotations

import ast
from importlib.util import resolve_name
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = ROOT / "src" / "goodfence"

FORBIDDEN_ROOTS = frozenset({"socket", "ssl", "http", "ftplib", "smtplib", "xmlrpc"})
FORBIDDEN_SUBMODULES = frozenset({"urllib.request", "urllib.error"})
REMOVED_NETWORKED_MODULES = (
    "review/providers.py",
    "review/runner.py",
    "review/arbitrate.py",
    "review/arbitration_contract.py",
    "review/http_child.py",
    "review/egress_policy.py",
)


def _package_for_source(rel: Path) -> str:
    parts = rel.parent.parts
    return "goodfence" + "".join(f".{part}" for part in parts)


def collect_imported_modules(source: str, package: str, filename: str = "<mem>") -> set[str]:
    """Return every module or `module.name` target referenced by `import` and `from ... import`."""
    tree = ast.parse(source, filename=filename)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base = resolve_name("." * node.level + (node.module or ""), package) if node.level else (node.module or "")
            if base:
                imported.add(base)
                for alias in node.names:
                    imported.add(f"{base}.{alias.name}")
    return imported


def find_forbidden_network_imports(source: str, package: str, filename: str = "<mem>") -> list[str]:
    """Return sorted forbidden stdlib network imports in `source` (allowing `urllib.parse`)."""
    hits: set[str] = set()
    for target in collect_imported_modules(source, package, filename=filename):
        top = target.split(".", 1)[0]
        if top in FORBIDDEN_ROOTS:
            hits.add(target)
        elif any(target == mod or target.startswith(mod + ".") for mod in FORBIDDEN_SUBMODULES):
            hits.add(target)
    return sorted(hits)


def test_k13_zero_network_imports_across_src_goodfence() -> None:
    """No module under `src/goodfence/` may import stdlib network stacks; `urllib.parse` stays allowed."""
    py_files = sorted(SRC_ROOT.rglob("*.py"))
    assert len(py_files) >= 100

    for removed in REMOVED_NETWORKED_MODULES:
        assert not (SRC_ROOT / removed).exists(), f"deleted module still present: {removed}"

    violations: dict[str, list[str]] = {}
    urllib_parse_users: set[str] = set()
    for path in py_files:
        rel = path.relative_to(SRC_ROOT)
        rel_str = rel.as_posix()
        src = path.read_text(encoding="utf-8")
        pkg = _package_for_source(rel)
        hits = find_forbidden_network_imports(src, pkg, filename=rel_str)
        if hits:
            violations[rel_str] = hits
        imported = collect_imported_modules(src, pkg, filename=rel_str)
        if any(m == "urllib.parse" or m.startswith("urllib.parse.") for m in imported):
            urllib_parse_users.add(rel_str)

    assert not violations, f"K13 forbidden network imports detected: {violations}"
    # Confirm pure-string URL helpers (`urllib.parse`) remain explicitly allowed and active.
    assert {"bug_report.py", "sarif.py", "agent/prepush_refs.py"} <= urllib_parse_users


@pytest.mark.parametrize(
    "injected",
    [
        "import socket\n",
        "from socket import create_connection\n",
        "import ssl\n",
        "import http.client\n",
        "from http import client\n",
        "import urllib.request\n",
        "from urllib.request import urlopen\n",
        "from urllib import request\n",
        "import urllib.error\n",
        "from urllib.error import URLError\n",
        "from urllib import error\n",
        "import ftplib\n",
        "import smtplib\n",
        "from xmlrpc.client import ServerProxy\n",
        "def lazy():\n    import socket\n",
    ],
)
def test_k13_negative_control_rejects_injected_network_imports(injected: str) -> None:
    """Negative control: every forbidden stdlib network import form fails K13 detection."""
    hits = find_forbidden_network_imports(injected, "goodfence.review")
    assert hits, f"K13 failed to catch injected import: {injected!r}"


@pytest.mark.parametrize(
    "allowed",
    [
        "import urllib.parse\n",
        "from urllib.parse import quote, quote_from_bytes, unquote_to_bytes\n",
        "from . import storage\n",
        "from ..terminal import safe_display_text\n",
    ],
)
def test_k13_allows_pure_url_parse_and_relative_imports(allowed: str) -> None:
    """Positive control: `urllib.parse` and internal relative imports pass K13 cleanly."""
    assert find_forbidden_network_imports(allowed, "goodfence.review") == []
