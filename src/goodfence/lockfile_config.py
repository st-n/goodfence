"""Cargo monitoring policy, canonical TOML and owner-review reasons."""

from collections.abc import Mapping
from dataclasses import dataclass, fields

from goodfence.config_values import guard_key
from goodfence.config_values import _array, is_layer_path

MAX_LOCKFILE_PATHS = 16
MAX_LOCKFILE_PATH_BYTES = 1_024


@dataclass(frozen=True, slots=True)
class CargoLockPolicy:
    """Version changes include downgrades as well as upgrades."""

    enabled: bool = False
    paths: tuple[str, ...] = ("Cargo.lock",)
    allow_version_change: bool = False
    allow_new_packages: bool = False
    allow_source_change: bool = False
    allow_checksum_change: bool = False
    allow_dep_edge_add: bool = False


_KEYS = tuple(field.name for field in fields(CargoLockPolicy))
_PREFIX = "config.lockfiles.cargo."


def _paths(values: object) -> tuple[str, ...]:
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_LOCKFILE_PATHS:
        raise ValueError(f"lockfiles.cargo.paths requires 1 to {MAX_LOCKFILE_PATHS} paths")
    seen = set()
    for path in values:
        if (
            not isinstance(path, str)
            or not is_layer_path(path)
            or len(path.encode()) > MAX_LOCKFILE_PATH_BYTES
            or any(c in path for c in "*?[]")
            or path.split("/")[-1] != "Cargo.lock"
            or {".git", ".goodfence"}.intersection(guard_key(path).split("/"))
        ):
            raise ValueError("invalid lockfiles.cargo.paths entry")
        if guard_key(path) in seen:
            raise ValueError("duplicate or conflicting lockfiles.cargo.paths entry")
        seen.add(guard_key(path))
    return tuple(sorted(values))


def parse_cargo_policy(raw: object) -> CargoLockPolicy:
    """Read the lockfiles table, including dormant permissions."""
    if not isinstance(raw, Mapping) or set(raw) - {"cargo"}:
        raise ValueError("lockfiles must be a table containing only cargo")
    cargo = raw.get("cargo", {})
    if not isinstance(cargo, Mapping) or set(cargo) - set(_KEYS):
        raise ValueError("invalid lockfiles.cargo table or unknown key")
    options = dict(cargo)
    for key, value in cargo.items():
        if key == "paths":
            options[key] = _paths(value)
        elif type(value) is not bool:
            raise ValueError(f"lockfiles.cargo.{key} must be a boolean")
    return CargoLockPolicy(**options)


def format_cargo_policy(policy: CargoLockPolicy) -> str:
    if policy == CargoLockPolicy():
        return ""
    lines = ["[lockfiles.cargo]"]
    for key in _KEYS:
        value = getattr(policy, key)
        rendered = _array(value) if key == "paths" else str(value).lower()
        lines.append(f"{key} = {rendered}")
    return "\n".join(lines) + "\n"


def diff_cargo_policy(
    old: CargoLockPolicy,
    new: CargoLockPolicy,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Both activation and retirement require dedicated owner review."""
    loosened = []
    tightened = []
    if old.enabled != new.enabled:
        change = "enabled" if new.enabled else "disabled"
        loosened.append(f"{_PREFIX}enabled {change}")
    for path in sorted(set(old.paths) - set(new.paths)):
        loosened.append(f"{_PREFIX}paths removed `{path}`")
    for path in sorted(set(new.paths) - set(old.paths)):
        loosened.append(f"{_PREFIX}paths added `{path}`")
    for key in _KEYS[2:]:
        if getattr(old, key) != getattr(new, key):
            if getattr(new, key):
                loosened.append(f"{_PREFIX}{key} enabled")
            else:
                tightened.append(f"{_PREFIX}{key} disabled")
    return (tuple(loosened), tuple(tightened))
