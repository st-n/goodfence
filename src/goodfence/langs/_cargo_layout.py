"""Legacy Cargo target discovery and manifest ancestry."""

import posixpath
import tomllib
from collections.abc import Iterator, Mapping
from pathlib import Path


def _cargo_layouts(files: dict[str, str]) -> dict[str, dict[str, str]]:
    """Map manifest directories to their explicit target paths."""
    layouts: dict[str, dict[str, str]] = {}
    for rel, src in files.items():
        if posixpath.basename(rel) != "Cargo.toml":
            continue
        try:
            manifest = tomllib.loads(src)
        except (tomllib.TOMLDecodeError, RecursionError):
            manifest = {}
        if "workspace" in manifest and not {"package", "project", "lib", "bin"}.intersection(manifest):
            continue  # A virtual workspace does not own its members' sources.
        targets: dict[str, str] = {}
        layouts[posixpath.dirname(rel)] = targets
        lib = manifest.get("lib")
        if isinstance(lib, dict) and isinstance(path := lib.get("path"), str) and path:
            targets["lib"] = posixpath.normpath(path)
        bins = manifest.get("bin")
        if isinstance(bins, list):
            for bin_target in bins:
                if not isinstance(bin_target, dict) or not isinstance(path := bin_target.get("path"), str) or not path:
                    continue
                name = bin_target.get("name")
                tag = name if isinstance(name, str) and name else Path(path).stem
                targets[f"bin/{tag}"] = posixpath.normpath(path)
    return layouts


def _cargo_roots(file_toks: Mapping[str, object], targets: dict[str, str]) -> list[tuple[str, str]]:
    """Discovers every independent Cargo target root (`lib.rs`, `main.rs`, `bin/*.rs`, `bin/*/main.rs`)."""
    # Retain physical paths in implicit crates too, so src/foo.rs and foo.rs stay distinct.
    in_src = "src/lib.rs" in file_toks or "src/main.rs" in file_toks
    if not in_src and "lib.rs" not in file_toks and "main.rs" not in file_toks:
        in_src = any(path.startswith("src/bin/") for path in file_toks)
    prefix = "src/" if targets or in_src else ""
    explicit_paths = set(targets.values())
    inferred = [("lib", prefix + "lib.rs"), ("main", prefix + "main.rs")]
    for path in sorted(file_toks):
        if not path.startswith(prefix):
            continue
        rel = path.removeprefix(prefix)
        parts = rel.split("/")
        if len(parts) == 2 and parts[0] == "bin" and parts[1].endswith(".rs"):
            inferred.append((f"bin/{parts[1][:-3]}", path))
        elif len(parts) == 3 and parts[0] == "bin" and parts[2] == "main.rs":
            inferred.append((f"bin/{parts[1]}", path))
    roots = [(tag, path) for tag, path in targets.items() if path in file_toks]
    roots.extend(
        (tag, path) for tag, path in inferred
        if path in file_toks and tag not in targets and path not in explicit_paths
    )
    return roots


def _cargo_targets(crate: str, file_toks: Mapping[str, object], targets: dict[str, str]) -> Iterator[tuple[str, str]]:
    """Walks every Cargo root independently (`lib.rs`, `main.rs`, `src/bin/**`) so `lib.rs` never shadows binary cycles."""
    roots = _cargo_roots(file_toks, targets)
    for tag, path in roots:
        suffix = f"::{tag}" if len(roots) > 1 and tag != "lib" else ""
        yield f"rust:{crate}{suffix}", path


def ancestors(directory: str):
    while directory:
        yield directory
        parent = posixpath.dirname(directory)
        if parent == directory:  # "/" (or "//") is its own dirname.
            break
        directory = parent
    yield ""


def cargo_owner(packages: Mapping[str, Mapping[str, object]], path: str) -> str | None:
    for parent in ancestors(posixpath.dirname(path)):
        candidate = posixpath.join(parent, "Cargo.toml")
        if candidate in packages:
            return candidate
    return None
