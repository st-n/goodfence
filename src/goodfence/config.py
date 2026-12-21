"""Configuration schema, strict key validation, polyglot defaults, and glob matching for `.goodfence/config.toml`."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from goodfence.agent.prepush_refs import load_toml

from goodfence.config_values import (
    AUTO_GATE_KEYS, AUTO_LANGS, GATE_KEYS, LANG_KEYS, SHADER_LANGS,
    CONFIG_REL, ConfigDiagnostic, SchemaError, CPP_LAYER_ONLY, CppLayerConfig, CppSearch, _TOML_ESCAPES,
    _compile_globs, _match_glob_pattern, _strip_leading_dot_slash, matches_any_glob, toml_str,
)
from goodfence.engine_config import EngineOptions, format_engine, parse_engine
from goodfence.lockfile_config import CargoLockPolicy, format_cargo_policy, parse_cargo_policy
from goodfence.model import LayerRule
from goodfence.script_config import ScriptConfig, format_scripts, parse_hooks, parse_script

CONFIG_SCHEMA = 1
_CANONICAL_POLICY_FILES = frozenset({
    CONFIG_REL, ".goodfence/baseline.toml", ".goodfence/waivers.toml", ".goodfence/variants.toml",
})

DEFAULT_EXCLUDE_DIRS: tuple[str, ...] = (
    ".git",
    "target",
    "build",
    "dist",
    "out",
    "third_party",
    "vendor",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".build",
    ".gradle",
    "Pods",
    "DerivedData",
    "obj",
    "external",
)

DEFAULT_GENERATED_GLOBS: tuple[str, ...] = (
    "**/*.pb.h",
    "**/*.pb.cc",
    "**/*_pb2.py",
    "**/*.g.cs",
    "**/*.min.js",
    "**/build/generated/**",
)

DEFAULT_VENDOR_GLOBS: tuple[str, ...] = ()

DEFAULT_WARN_LINES = 1200
DEFAULT_FAIL_LINES = 2500
DEFAULT_CYCLE_GATE: tuple[str, ...] = ("python", "rust", "jsts")

LANG_ALIASES: dict[str, str] = {
    "ts": "jsts", "js": "jsts", "c++": "cpp", "c": "cpp", "cs": "csharp",
    "swift": "mobile", "kotlin": "mobile", "py": "python", "rs": "rust",
}
GATE_ALIASES: dict[str, tuple[str, ...]] = {
    "ts": ("jsts",), "js": ("jsts",), "c++": ("cpp",), "c": ("cpp",), "cs": ("csharp",),
    "py": ("python",), "rs": ("rust",), "mobile": ("swift", "kotlin"),
}

VALID_MODES: frozenset[str] = frozenset({"local", "team"})

ALLOWED_ROOT_KEYS: frozenset[str] = frozenset({
    "schema", "mode", "target", "languages", "exclude_dirs", "generated_globs",
    "vendor_globs", "protected_globs", "size", "cycles", "layers", "lockfiles", "shell", "powershell", "hooks",
    "tests", "ci",
})
ALLOWED_SIZE_KEYS: frozenset[str] = frozenset({"warn_lines", "fail_lines", "compression"})
ALLOWED_CYCLES_KEYS: frozenset[str] = frozenset({"gate"})
ALLOWED_TEST_INTEGRITY_KEYS: frozenset[str] = frozenset({"oracle_globs", "junit_enabled", "per_package_floor"})

_KEY_HINTS: dict[str, str] = {
    "max_file_lines": "use `[size] fail_lines`",
    "max_lines": "use `[size] fail_lines`",
    "hard_fail_lines": "use `[size] fail_lines`",
    "fail_lines": "use `[size] fail_lines`",
    "soft_warn_lines": "use `[size] warn_lines`",
    "warn_file_lines": "use `[size] warn_lines`",
    "warn_lines": "use `[size] warn_lines`",
    "exclude_globs": "use `generated_globs` or `vendor_globs`",
    "excludes": "use `exclude_dirs`",
    "langs": "use `languages`",
    "cycle_gate": "use `[cycles] gate`",
    "gate": "use `[cycles] gate`",
}

_SIZE_KEY_HINTS: dict[str, str] = {
    "max_file_lines": "use `fail_lines`",
    "max_lines": "use `fail_lines`",
    "hard_fail_lines": "use `fail_lines`",
    "soft_warn_lines": "use `warn_lines`",
    "warn_file_lines": "use `warn_lines`",
}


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


@dataclass(frozen=True)
class GoodfenceConfig:
    """Resolved `.goodfence/config.toml` configuration with locked polyglot defaults."""

    schema: int = CONFIG_SCHEMA
    mode: str = "team"
    target: str | None = None
    languages: str | tuple[str, ...] = "auto"
    exclude_dirs: tuple[str, ...] = DEFAULT_EXCLUDE_DIRS
    generated_globs: tuple[str, ...] = DEFAULT_GENERATED_GLOBS
    vendor_globs: tuple[str, ...] = DEFAULT_VENDOR_GLOBS
    warn_lines: int = DEFAULT_WARN_LINES
    fail_lines: int = DEFAULT_FAIL_LINES
    cycles_gate: tuple[str, ...] = DEFAULT_CYCLE_GATE
    layer_rules: tuple[LayerRule, ...] = field(default=(), kw_only=True)
    compression: str = field(default="off", kw_only=True)
    engine: EngineOptions = field(default=EngineOptions(), kw_only=True)
    cpp: CppLayerConfig | None = field(default=None, kw_only=True)
    shell: ScriptConfig = field(default=ScriptConfig(), kw_only=True)
    powershell: ScriptConfig = field(default=ScriptConfig(), kw_only=True)
    allow_orphan_refs: tuple[str, ...] = field(default=(), kw_only=True)
    cargo_lock: CargoLockPolicy = field(default=CargoLockPolicy(), kw_only=True)
    test_integrity: TestIntegrityConfig = field(default=TestIntegrityConfig(), kw_only=True)
    ci: CiConfig = field(default=DEFAULT_CI_CONFIG, kw_only=True)
    protected_globs: tuple[str, ...] = ()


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


def parse_config(text: str) -> tuple[GoodfenceConfig | None, str | None]:
    """Parses and strictly validates `.goodfence/config.toml`, rejecting unknown keys with hints."""
    try:
        doc = load_toml(text)
    except Exception as exc:
        return None, f"malformed {CONFIG_REL}: {exc}"
    if not isinstance(doc, dict):
        return None, f"{CONFIG_REL}: root must be a TOML table"

    unknown_root = sorted(set(doc.keys()) - ALLOWED_ROOT_KEYS)
    if unknown_root:
        return None, _format_unknown_key_error("", unknown_root[0], _KEY_HINTS, ALLOWED_ROOT_KEYS)

    schema = doc.get("schema", CONFIG_SCHEMA)
    if isinstance(schema, bool) or schema != CONFIG_SCHEMA:
        return None, f"{CONFIG_REL}: unsupported schema {schema!r} (expected {CONFIG_SCHEMA})"

    mode_raw = doc.get("mode", "team")
    if not isinstance(mode_raw, str) or mode_raw not in VALID_MODES:
        return None, f"{CONFIG_REL}: `mode` must be 'local' or 'team'"

    target_raw = doc.get("target")
    if target_raw is not None and (not isinstance(target_raw, str) or not target_raw.strip()):
        return None, f"{CONFIG_REL}: `target` must be a non-empty string"

    langs_raw = doc.get("languages", "auto")
    if isinstance(langs_raw, str):
        languages: str | tuple[str, ...] = langs_raw
    elif isinstance(langs_raw, list) and all(isinstance(x, str) for x in langs_raw):
        languages = tuple(langs_raw)
    else:
        return None, f"{CONFIG_REL}: `languages` must be 'auto' or a list of strings"
    names = languages.split(",") if isinstance(languages, str) else languages
    names = tuple(name.strip().lower() for name in names if name.strip())
    if names == ("auto",):
        languages = "auto"
    else:
        for name in names:
            if name not in LANG_KEYS and name not in LANG_ALIASES:
                return None, f"{CONFIG_REL}: unknown language `{name}` in `languages`"

    try:
        exclude_dirs = (
            _str_tuple(doc["exclude_dirs"], "exclude_dirs")
            if "exclude_dirs" in doc
            else DEFAULT_EXCLUDE_DIRS
        )
        generated_globs = (
            _str_tuple(doc["generated_globs"], "generated_globs")
            if "generated_globs" in doc
            else DEFAULT_GENERATED_GLOBS
        )
        vendor_globs = (
            _str_tuple(doc["vendor_globs"], "vendor_globs")
            if "vendor_globs" in doc
            else DEFAULT_VENDOR_GLOBS
        )
        protected_globs = tuple(sorted(set(_str_tuple(doc.get("protected_globs", []), "protected_globs"))))
    except ValueError as exc:
        return None, str(exc)
    for glob in protected_globs:
        if not _valid_repo_glob(glob):
            return None, (
                f"{CONFIG_REL}: `protected_globs` entries must be printable repo-relative globs without "
                "backslashes, empty, `.` or `..` components, leading or trailing component whitespace, "
                "or embedded `**`. Exact canonical policy paths are excluded."
            )

    size_tbl = doc.get("size", {})
    if not isinstance(size_tbl, dict):
        return None, f"{CONFIG_REL}: [size] must be a table"
    unknown_size = sorted(set(size_tbl.keys()) - ALLOWED_SIZE_KEYS)
    if unknown_size:
        return None, _format_unknown_key_error("size", unknown_size[0], _SIZE_KEY_HINTS, ALLOWED_SIZE_KEYS)

    compression = size_tbl.get("compression", "off")
    if compression not in ("off", "warn"):
        return None, f"{CONFIG_REL}: [size] compression must be 'off' or 'warn' (advisory only, no 'enforce')"
    warn_lines = size_tbl.get("warn_lines", DEFAULT_WARN_LINES)
    fail_lines = size_tbl.get("fail_lines", DEFAULT_FAIL_LINES)
    if (
        not isinstance(warn_lines, int)
        or isinstance(warn_lines, bool)
        or warn_lines <= 0
        or not isinstance(fail_lines, int)
        or isinstance(fail_lines, bool)
        or fail_lines <= 0
    ):
        return None, f"{CONFIG_REL}: [size] warn_lines/fail_lines must be positive integers"

    cycles_tbl = doc.get("cycles", {})
    if not isinstance(cycles_tbl, dict):
        return None, f"{CONFIG_REL}: [cycles] must be a table"
    unknown_cycles = sorted(set(cycles_tbl.keys()) - ALLOWED_CYCLES_KEYS)
    if unknown_cycles:
        return None, _format_unknown_key_error("cycles", unknown_cycles[0], {}, ALLOWED_CYCLES_KEYS)

    gate_raw = cycles_tbl.get("gate", list(DEFAULT_CYCLE_GATE))
    if isinstance(gate_raw, str) and gate_raw.strip().lower() == "all":
        cycles_gate = GATE_KEYS
    else:
        try:
            gates = _str_tuple(gate_raw, "cycles.gate")
        except ValueError as exc:
            return None, str(exc)
        expanded: list[str] = []
        for name in gates:
            key = name.strip().lower()
            if key not in GATE_KEYS and key not in GATE_ALIASES:
                return None, f"{CONFIG_REL}: unknown language `{name}` in `cycles.gate`"
            expanded.extend(GATE_ALIASES.get(key, (key,)))
        cycles_gate = tuple(dict.fromkeys(expanded))

    layer_rules: tuple[LayerRule, ...] = ()
    cpp = None
    engine = EngineOptions()
    if "layers" in doc:
        from goodfence.layer_config import parse_layers

        enabled = {LANG_ALIASES.get(name, name) for name in names} if names and languages != "auto" else set(AUTO_LANGS)
        try:
            engine, remainder = parse_engine(doc["layers"])
            layer_rules, cpp = parse_layers(remainder, enabled)
            for lang in (*SHADER_LANGS, "csharp"):
                if lang in doc["layers"] and not any(lang in rule.langs for rule in layer_rules):
                    raise ValueError(f"{CONFIG_REL}: layers.{lang} requires an enabled {lang} rule")
            for rule in layer_rules:
                if rule.from_role or rule.to_role:
                    if rule.langs != ("csharp",) or not engine.csharp.unity:
                        raise ValueError(f"{CONFIG_REL}: {rule.id} roles require only csharp and unity = true")
                    if rule.to_role and not rule.to_globs:
                        raise ValueError(f"{CONFIG_REL}: {rule.id} to_role requires to")
        except SchemaError as exc:
            return None, ConfigDiagnostic(str(exc))
        except ValueError as exc:
            return None, str(exc)

    try:
        shell = parse_script(doc, "shell")
        powershell = parse_script(doc, "powershell")
        refs = parse_hooks(doc)
        ci = parse_ci(doc)
    except ValueError as exc:
        return None, ConfigDiagnostic(f"{CONFIG_REL}: {exc}")
    try:
        cargo_lock = parse_cargo_policy(doc.get("lockfiles", {}))
    except ValueError as exc:
        return None, f"{CONFIG_REL}: {exc}"

    test_integrity, ti_err = _parse_test_integrity(doc.get("tests"))
    if ti_err is not None:
        return None, ConfigDiagnostic(ti_err)

    return (
        GoodfenceConfig(
            schema=CONFIG_SCHEMA,
            mode=mode_raw,
            target=target_raw.strip() if isinstance(target_raw, str) else None,
            languages=languages,
            exclude_dirs=exclude_dirs,
            generated_globs=generated_globs,
            vendor_globs=vendor_globs,
            warn_lines=warn_lines,
            fail_lines=fail_lines,
            compression=compression,
            cycles_gate=cycles_gate,
            protected_globs=protected_globs,
            layer_rules=layer_rules,
            cpp=cpp,
            engine=engine,
            cargo_lock=cargo_lock,
            test_integrity=test_integrity,
            shell=shell, powershell=powershell, allow_orphan_refs=refs, ci=ci,
        ),
        None,
    )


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


def load_config(repo: Path) -> tuple[GoodfenceConfig | None, str | None]:
    """Loads `.goodfence/config.toml` from `repo` or returns default `GoodfenceConfig()` if absent."""
    cfg_path = repo / CONFIG_REL
    try:
        if cfg_path.is_symlink():
            return None, f"{CONFIG_REL}: policy file must be a regular file (symlink refused)"
        if not cfg_path.is_file():
            return GoodfenceConfig(), None
        return parse_config(cfg_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, OSError) as exc:
        return None, f"{CONFIG_REL}: cannot read policy file: {exc}"


def format_config(
    *,
    target: str | None = "origin/main",
    mode: str = "local",
    languages: str | tuple[str, ...] = "auto",
    exclude_dirs: tuple[str, ...] = DEFAULT_EXCLUDE_DIRS,
    generated_globs: tuple[str, ...] = DEFAULT_GENERATED_GLOBS,
    vendor_globs: tuple[str, ...] = DEFAULT_VENDOR_GLOBS,
    warn_lines: int = DEFAULT_WARN_LINES,
    fail_lines: int = DEFAULT_FAIL_LINES,
    cycles_gate: tuple[str, ...] = DEFAULT_CYCLE_GATE,
    protected_globs: tuple[str, ...] = (),
    layer_rules: tuple[LayerRule, ...] = (),
    cpp: CppLayerConfig | None = None,
    engine: EngineOptions = EngineOptions(),
    compression: str = "off",
    cargo_lock: CargoLockPolicy = CargoLockPolicy(),
    test_integrity: TestIntegrityConfig = TestIntegrityConfig(),
    shell: ScriptConfig = ScriptConfig(), powershell: ScriptConfig = ScriptConfig(),
    allow_orphan_refs: tuple[str, ...] = (),
    ci: CiConfig = DEFAULT_CI_CONFIG,
) -> str:
    """Formats a deterministic `.goodfence/config.toml` with locked polyglot defaults."""
    if compression not in ("off", "warn"):
        raise ValueError("compression must be 'off' or 'warn'")
    ex_s = ", ".join(toml_str(d) for d in exclude_dirs)
    gen_s = ", ".join(toml_str(g) for g in generated_globs)
    ven_s = ", ".join(toml_str(g) for g in vendor_globs)
    gate_s = ", ".join(toml_str(g) for g in cycles_gate)
    langs_s = toml_str(languages) if isinstance(languages, str) else "[" + ", ".join(map(toml_str, languages)) + "]"
    lines = [
        f"schema = {CONFIG_SCHEMA}",
        f"mode = {toml_str(mode)}",
        *([f"target = {toml_str(target)}"] if target is not None else []),
        f"languages = {langs_s}",
        f"exclude_dirs = [{ex_s}]",
        f"generated_globs = [{gen_s}]",
        f"vendor_globs = [{ven_s}]",
        *([f"protected_globs = [{', '.join(toml_str(g) for g in protected_globs)}]"] if protected_globs else []),
        "",
        "[size]",
        f"warn_lines = {warn_lines}",
        f"fail_lines = {fail_lines}",
        *(['compression = "warn"'] if compression == "warn" else []),
        "",
        "[cycles]",
        f"gate = [{gate_s}]",
        "",
    ]
    lines.extend(format_scripts(shell, powershell, allow_orphan_refs))
    lines.extend(format_ci(ci))
    if cpp is not None:
        from goodfence.layer_config import format_cpp_config

        lines.append(format_cpp_config(cpp))
    if section := format_engine(engine):
        lines.extend(("", section))
    if layer_rules:
        from goodfence.layer_config import format_layer_rules

        lines.extend(("", format_layer_rules(layer_rules)))
    if cargo := format_cargo_policy(cargo_lock):
        if lines[-1]:
            lines.append("")
        lines.extend((cargo.rstrip("\n"), ""))
    if test_integrity != TestIntegrityConfig():
        ti_lines = ["[tests.integrity]",
                    *([f"oracle_globs = [{', '.join(toml_str(g) for g in test_integrity.oracle_globs)}]"] if test_integrity.oracle_globs else []),
                    *(["junit_enabled = true"] if test_integrity.junit_enabled else []),
                    *(["per_package_floor = false"] if not test_integrity.per_package_floor else []), ""]
        lines.extend(([""] if lines[-1] else []) + ti_lines)
    return "\n".join(lines)
