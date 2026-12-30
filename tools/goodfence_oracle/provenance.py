"""Portable byte inventory of the imported runtime and this standalone oracle."""
import hashlib
import json
import os
from pathlib import Path
import sys


def digest(data):
    return hashlib.sha256(data).hexdigest()


def tree(folder):
    rows = []
    for path in sorted(folder.rglob("*")):
        if "__pycache__" in path.parts:
            continue
        if path.is_symlink():
            raise ValueError(f"nonregular source {path}")
        if path.is_file():
            rows.append((path.relative_to(folder).as_posix(), digest(path.read_bytes())))
    if not rows:
        raise ValueError("empty runtime inventory")
    return digest(json.dumps(rows, separators=(",", ":")).encode())


def snapshot():
    import goodfence
    from goodfence.langs import _cpp_scan, _cpp_resolve
    if os.environ.get("PYTHONDONTWRITEBYTECODE") != "1" or not sys.dont_write_bytecode:
        raise ValueError("set PYTHONDONTWRITEBYTECODE=1 before launching")
    runtime = Path(goodfence.__file__).resolve().parent
    pins = dict(runtime=tree(runtime), oracle=tree(Path(__file__).resolve().parent))
    for name, module in (("scanner", _cpp_scan), ("resolver", _cpp_resolve)):
        source = Path(module.__file__).resolve()
        if source.parent != runtime / "langs" or source.suffix != ".py":
            raise ValueError("unexpected imported source")
        pins[name] = digest(source.read_bytes())
    return pins


def expected(lock, role):
    p = lock["provenance"]
    return dict(runtime=p["builds"][role]["imported_package_sha256"],
                oracle=p["configurations"]["oracle"],
                **{k: p["configurations"][role + "." + k] for k in ("scanner", "resolver")})


def verify(pins):
    actual = snapshot()
    if pins != actual:
        raise ValueError(f"provenance mismatch {actual}")
    return actual


def inventory(expected_ids, observed):
    ids, seen = list(expected_ids), list(observed)
    if not ids or len(set(ids)) != len(ids) or len(set(seen)) != len(seen) or set(ids) != set(seen):
        raise ValueError("duplicate, unknown or truncated inventory")
