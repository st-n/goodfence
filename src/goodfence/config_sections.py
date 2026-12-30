"""Test integrity and CI sections, including shared config field validation."""

from __future__ import annotations

from dataclasses import dataclass

from goodfence.config_values import CONFIG_REL, toml_str

_CANONICAL_POLICY_FILES = frozenset({
    CONFIG_REL, ".goodfence/baseline.toml", ".goodfence/waivers.toml", ".goodfence/variants.toml",
})
ALLOWED_TEST_INTEGRITY_KEYS: frozenset[str] = frozenset({"oracle_globs", "junit_enabled", "per_package_floor"})


@dataclass(frozen=True, slots=True)
class TestIntegrityConfig:
    oracle_globs: tuple[str, ...] = ()
    junit_enabled: bool = False
    per_package_floor: bool = True


@dataclass(frozen=True, slots=True)
class CiConfig:
    """CI-gate analysis and canonical linter-config slice configuration ([ci] / [ci.required])."""

    workflows: bool = True
    scripts_json: bool = True
    makefiles: bool = True
    config_slices: bool = True
    required_commands: tuple[str, ...] = ()


DEFAULT_CI_CONFIG = CiConfig()
_CI_BOOL_KEYS = ("workflows", "scripts_json", "makefiles", "config_slices")
_ALLOWED_CI_KEYS = frozenset((*_CI_BOOL_KEYS, "required_commands", "required"))


def _ci_commands(raw: object) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(
        isinstance(v, str) and v.strip() == v and v and not any(ord(c) < 32 or ord(c) == 127 for c in v)
        for v in raw
    ):
        raise ValueError("ci.required_commands requires a list of nonempty strings")
    return tuple(raw)


def parse_ci(doc: dict) -> CiConfig:
    row = doc.get("ci", {})
    if not isinstance(row, dict) or row.keys() - _ALLOWED_CI_KEYS:
        raise ValueError("invalid [ci] configuration")
    bools: dict[str, bool] = {}
    for key in _CI_BOOL_KEYS:
        val = row.get(key, True)
        if not isinstance(val, bool):
            raise ValueError(f"[ci] `{key}` must be a boolean")
        bools[key] = val
    has_direct = "required_commands" in row
    req_tbl = row.get("required")
    if req_tbl is not None:
        if not isinstance(req_tbl, dict) or req_tbl.keys() - {"required_commands"}:
            raise ValueError("invalid [ci.required] configuration")
        if has_direct and "required_commands" in req_tbl:
            raise ValueError("[ci] cannot set both required_commands and [ci.required] required_commands")
    if has_direct:
        cmds = _ci_commands(row["required_commands"])
    elif isinstance(req_tbl, dict) and "required_commands" in req_tbl:
        cmds = _ci_commands(req_tbl["required_commands"])
    else:
        cmds = ()
    if not bools["workflows"] and cmds:
        raise ValueError("[ci] cannot set required_commands when workflows = false")
    return CiConfig(required_commands=cmds, **bools)


def format_ci(ci: CiConfig) -> list[str]:
    if ci == DEFAULT_CI_CONFIG:
        return []
    lines = ["[ci]"]
    for key in _CI_BOOL_KEYS:
        val = getattr(ci, key)
        if not val:
            lines.append(f"{key} = false")
    if ci.required_commands:
        arr = "[" + ", ".join(toml_str(v) for v in ci.required_commands) + "]"
        lines.append(f"required_commands = {arr}")
    lines.append("")
    return lines


def diff_ci(old: CiConfig, new: CiConfig, loosened: list[str], tightened: list[str]) -> None:
    for key in _CI_BOOL_KEYS:
        a, b = getattr(old, key), getattr(new, key)
        if a != b:
            (tightened if b else loosened).append(f"config.ci.{key} {'enabled' if b else 'disabled'}")
    for item in sorted(set(new.required_commands) - set(old.required_commands)):
        tightened.append(f"config.ci.required_commands added `{item}`")
    for item in sorted(set(old.required_commands) - set(new.required_commands)):
        loosened.append(f"config.ci.required_commands removed `{item}`")


def _str_tuple(raw: object, field_name: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise ValueError(f"{CONFIG_REL}: `{field_name}` must be a list of strings")
    return tuple(raw)


def _format_unknown_key_error(section: str, key: str, hints: dict[str, str], allowed: frozenset[str]) -> str:
    prefix = f"{CONFIG_REL}: unknown key `{key}`"
    if section:
        prefix += f" in [{section}]"
    hint = hints.get(key)
    if hint:
        return f"{prefix} (hint: {hint})"
    return f"{prefix} (allowed: {', '.join(sorted(allowed))})"


def _valid_repo_glob(glob: str) -> bool:
    return (glob.isprintable() and "\\" not in glob
            and glob.casefold() not in _CANONICAL_POLICY_FILES
            and not any(p in ("", ".", "..") or p != p.strip() or ("**" in p and p != "**") for p in glob.split("/")))


def _parse_test_integrity(raw: object) -> tuple[TestIntegrityConfig, str | None]:
    if raw is None: return TestIntegrityConfig(), None
    if not isinstance(raw, dict): return TestIntegrityConfig(), f"{CONFIG_REL}: [tests] must be a table"
    if unknown := sorted(set(raw) - {"integrity"}):
        return TestIntegrityConfig(), _format_unknown_key_error("tests", unknown[0], {}, frozenset({"integrity"}))
    tbl = raw.get("integrity", {})
    if not isinstance(tbl, dict): return TestIntegrityConfig(), f"{CONFIG_REL}: [tests.integrity] must be a table"
    if unknown := sorted(set(tbl) - ALLOWED_TEST_INTEGRITY_KEYS):
        return TestIntegrityConfig(), _format_unknown_key_error("tests.integrity", unknown[0], {}, ALLOWED_TEST_INTEGRITY_KEYS)
    try: oracle_globs = tuple(sorted(set(_str_tuple(tbl.get("oracle_globs", []), "tests.integrity.oracle_globs"))))
    except ValueError as exc: return TestIntegrityConfig(), str(exc)
    if (bad := next((g for g in oracle_globs if not _valid_repo_glob(g) or "[" in g or "]" in g), None)) is not None:
        return TestIntegrityConfig(), f"{CONFIG_REL}: invalid `tests.integrity.oracle_globs` entry {bad!r}"
    je, pf = tbl.get("junit_enabled", False), tbl.get("per_package_floor", True)
    if not isinstance(je, bool) or not isinstance(pf, bool):
        return TestIntegrityConfig(), f"{CONFIG_REL}: [tests.integrity] junit_enabled and per_package_floor must be booleans"
    return TestIntegrityConfig(oracle_globs=oracle_globs, junit_enabled=je, per_package_floor=pf), None


def format_test_integrity(config: TestIntegrityConfig) -> list[str]:
    if config == TestIntegrityConfig():
        return []
    lines = ["[tests.integrity]"]
    if config.oracle_globs:
        lines.append(f"oracle_globs = [{', '.join(toml_str(g) for g in config.oracle_globs)}]")
    if config.junit_enabled:
        lines.append("junit_enabled = true")
    if not config.per_package_floor:
        lines.append("per_package_floor = false")
    return [*lines, ""]
