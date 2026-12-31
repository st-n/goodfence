"""Grammar and canonical identities for directed layer policies."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from datetime import date, datetime, timezone

from goodfence.config_values import (
    CONFIG_REL, SchemaError, CppLayerConfig, CppSearch, SHADER_LANGS, SCRIPT_LANGS, matches_any_glob, toml_str,
    _DRIVE, _MAX_ENTRIES, _MAX_LITERAL_BYTES, _ORDINARY_PATH, _RULE_ID, _array, _has_control,
    _is_selector, _roots, _selectors, _strings, _valid_literal, is_layer_path,
    assembly_name, dll_name, engine_path, namespace_name, package_name, shader_header,
)
from goodfence.model import LayerKey, LayerRule

LAYER_SUPPORTED_LANGS = ("rust", "python", "jsts", "cpp", *SHADER_LANGS, "csharp", *SCRIPT_LANGS)
LAYER_RULE_FORBIDDEN = "goodfence-layer-forbidden"
LAYER_RULE_UNRESOLVED = "goodfence-layer-unresolved"
LAYER_RULE_STALE = "goodfence-layer-debt-stale"
LAYER_RULE_INTEGRITY = "goodfence-layer-input-integrity"
LAYER_ALL_RULE_IDS = frozenset({
    LAYER_RULE_FORBIDDEN, LAYER_RULE_UNRESOLVED, LAYER_RULE_STALE, LAYER_RULE_INTEGRITY,
})

_JS_COMPONENT = r"[a-z0-9][a-z0-9._-]*"
_EXTERNAL = {
    "rust": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*"),
    "python": re.compile(r"[A-Za-z_][A-Za-z0-9_]*"),
    "jsts": re.compile(rf"(?:@{_JS_COMPONENT}/)?{_JS_COMPONENT}"),
}
_FORMS = {
    "shell": frozenset({"shell-source"}),
    "powershell": frozenset({"ps-dot-source", "ps-import-module", "ps-using-module"}),
    "wgsl": frozenset({"wesl-import", "wesl-use", "oil-import"}),
    "hlsl": frozenset({"hlsl-include"}),
    "gdshader": frozenset({"gd-include"}),
    "csharp": frozenset({"cs-import", "cs-static", "cs-alias", "cs-qualified",
                         "cs-assembly", "cs-asmref", "cs-dll"}),
    "cpp": frozenset({"cpp-include", "cpp-include-next", "cpp-import", "cpp-embed",
                      "cpp-header-unit", "cpp-module-import", "cpp-module-impl"}),
    "rust": frozenset({"cargo-dep", "rust-use", "rust-mod", "rust-path", "rust-include"}),
    "python": frozenset({"py-import", "py-from", "py-load"}),
    "jsts": frozenset({"js-import", "js-export", "js-load"}),
}
_RULE_FIELDS = frozenset({"id", "langs", "from", "to", "to_external", "except_from", "dev", "waivable", "reason",
                          "from_role", "to_role"})
_EDGE_FIELDS = ("rule", "lang", "source", "kind", "target")
_WAIVER_FIELDS = frozenset({"id", "rule", "symbol", "reason", "expires"})
MAX_OPERAND_BYTES = 8192
_SEARCH_REQUIRED = frozenset({"id", "from", "include_roots"})
_SEARCH_FIELDS = _SEARCH_REQUIRED | {"quote_roots", "system_roots", "entry_root"}
_CPP_FIELDS = frozenset({
    "include_roots", "internal_headers", "external_headers", "generated_headers",
    "uht_generated_headers", "search",
})

# Frozen RC5 names shared by schema validation and resolution.
STANDARD_HEADERS = frozenset("""
aio.h algorithm any arpa/inet.h array assert.h atomic barrier bit bitset
cassert cctype cerrno cfenv cfloat charconv chrono cinttypes climits clocale
cmath codecvt compare complex complex.h concepts condition_variable coroutine
cpio.h csetjmp csignal cstdarg cstddef cstdint cstdio cstdlib cstring ctime
ctype.h cuchar cwchar cwctype deque devctl.h dirent.h dlfcn.h endian.h
errno.h exception execution expected fcntl.h fenv.h filesystem flat_map
flat_set float.h fmtmsg.h fnmatch.h format forward_list fstream ftw.h
functional future generator glob.h grp.h iconv.h initializer_list inttypes.h
iomanip ios iosfwd iostream iso646.h istream iterator langinfo.h latch libgen.h
libintl.h limits limits.h list locale locale.h map math.h mdspan memory
memory_resource monetary.h mqueue.h mutex ndbm.h net/if.h netdb.h
netinet/in.h netinet/tcp.h new nl_types.h numbers numeric optional ostream
poll.h print pthread.h pwd.h queue random ranges ratio regex regex.h sched.h
scoped_allocator search.h semaphore semaphore.h set setjmp.h shared_mutex
signal.h source_location span spanstream spawn.h sstream stack stacktrace
stdalign.h stdarg.h stdatomic.h stdbit.h stdbool.h stdckdint.h stddef.h
stdexcept stdfloat stdint.h stdio.h stdlib.h stdnoreturn.h stop_token streambuf
string string.h string_view strings.h strstream syncstream sys/ipc.h sys/mman.h
sys/msg.h sys/resource.h sys/select.h sys/sem.h sys/shm.h sys/socket.h
sys/stat.h sys/statvfs.h sys/time.h sys/times.h sys/types.h sys/uio.h sys/un.h
sys/utsname.h sys/wait.h syslog.h system_error tar.h termios.h tgmath.h thread
threads.h time.h tuple type_traits typeindex typeinfo uchar.h unistd.h
unordered_map unordered_set utility utmpx.h valarray variant vector version
wchar.h wctype.h wordexp.h
""".split())
_STANDARD_HEADERS = STANDARD_HEADERS  # Compatibility with the original schema API.


def compact_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def is_external_name(lang: str, value: str) -> bool:
    if lang in SCRIPT_LANGS:
        return bool(value and value.isprintable() and not set("*?[]") & set(value))
    if lang == "wgsl":
        return package_name(value)
    if lang == "hlsl":
        return shader_header(value)
    if lang == "gdshader":
        return False
    if lang == "csharp":
        prefix, sep, name = value.partition(":")
        valid = {"ns": namespace_name, "asm": assembly_name, "dll": dll_name}.get(prefix)
        return bool(sep and valid and valid(name))
    if lang == "cpp":
        return all(part not in {".", ".."} and re.fullmatch(r"[A-Za-z0-9_+.-]+", part)
                   for part in value.split("/"))
    return bool(_EXTERNAL[lang].fullmatch(value))


def parse_layer_rules(
    table: Mapping[str, object], enabled_languages: Sequence[str] | set[str],
) -> tuple[LayerRule, ...]:
    return parse_layers(table, enabled_languages)[0]


def _cpp_search(rows: object, label: str) -> tuple[CppSearch, ...]:
    if not isinstance(rows, list) or len(rows) > _MAX_ENTRIES:
        raise ValueError(f"{label} must be an array of at most {_MAX_ENTRIES} search tables")
    profiles: dict[str, CppSearch] = {}
    for index, row in enumerate(rows, 1):
        at = f"{label}[{index}]"
        if not isinstance(row, Mapping):
            raise ValueError(f"{at} must be a search table")
        missing = _SEARCH_REQUIRED.difference(row)
        unknown = set(row) - _SEARCH_FIELDS
        if missing or unknown:
            raise ValueError(f"{at} missing required fields {sorted(missing)}, unknown fields {sorted(unknown)}")
        name = row["id"]
        if not isinstance(name, str) or not _RULE_ID.fullmatch(name) or name in profiles:
            raise ValueError(f"{at}.id invalid or duplicate profile ID: {name!r}")
        at += f" ({name})"
        sources = _selectors(row, "from", at)
        quote = _roots(row, "quote_roots", at)
        include = _roots(row, "include_roots", at)
        system = _roots(row, "system_roots", at)
        chain = quote + include + system
        if len(set(chain)) != len(chain):
            raise ValueError(f"{at} duplicate root across quote_roots, include_roots and system_roots")
        entry = row.get("entry_root")
        if "entry_root" in row and (not isinstance(entry, str) or entry not in chain):
            raise ValueError(f"{at}.entry_root must name a root in this profile: {entry!r}")
        profiles[name] = CppSearch(name, sources, include, quote, system, entry)
    return tuple(profiles[name] for name in sorted(profiles))


def _header_matches(name: str, selector: str) -> bool:
    # Header selectors allow only exact names or a literal directory and descendants.
    return name == selector or (selector.endswith("/**") and name.startswith(selector[:-2]))


def _cpp_config(table: Mapping[str, object], required: bool) -> CppLayerConfig | None:
    label = f"{CONFIG_REL}: layers.cpp"
    if required != ("cpp" in table):
        raise SchemaError(f"{label} required exactly when cpp rules are present")
    if not required:
        return None
    row = table["cpp"]
    if not isinstance(row, Mapping) or "include_roots" not in row:
        raise ValueError(f"{label} requires a table with include_roots")
    if unknown := set(row) - _CPP_FIELDS:
        raise ValueError(f"{label} unknown field {min(unknown)!r}")
    flat = _roots(row, "include_roots", label)
    uht = row.get("uht_generated_headers", False)
    if type(uht) is not bool:
        raise ValueError(f"{label}.uht_generated_headers must be a Boolean")
    internal = _strings(row, "internal_headers", label, empty=True)
    external = _strings(row, "external_headers", label, empty=True)
    generated = _strings(row, "generated_headers", label, empty=True)
    declarations = internal + external
    for name in declarations:
        if not is_external_name("cpp", name.removesuffix("/**")):
            raise ValueError(f"{label} invalid header selector: {name!r}")
        if uht and re.fullmatch(r"[^/]+\.generated\.h", name):
            raise ValueError(f"{label} header conflicts with uht_generated_headers: {name!r}")
    for left in internal:
        for right in external:
            if _header_matches(left, right) or _header_matches(right, left):
                raise ValueError(f"{label} overlapping header declarations: {left!r}, {right!r}")
    for name in generated:
        if not is_external_name("cpp", name) or name in STANDARD_HEADERS:
            raise ValueError(f"{label}.generated_headers requires exact nonstandard names: {name!r}")
        if any(_header_matches(name, selector) for selector in declarations):
            raise ValueError(f"{label}.generated_headers overlaps another header declaration: {name!r}")
    return CppLayerConfig(
        flat, internal, external, generated_headers=generated, uht_generated_headers=uht,
        search=_cpp_search(row.get("search", []), f"{label}.search"),
    )


def parse_layers(table: Mapping[str, object], enabled_languages: Sequence[str] | set[str]
                 ) -> tuple[tuple[LayerRule, ...], CppLayerConfig | None]:
    """Validate the whole table before exposing either rules or ownership."""
    label = f"{CONFIG_REL}: layers"
    if not isinstance(table, Mapping):
        raise ValueError(f"{label} must be a table: {table!r}")
    if unknown := set(table) - {"forbid", "cpp"}:
        raise ValueError(f"{label} unknown field {min(unknown)!r}")
    rows = table.get("forbid", [])
    if not isinstance(rows, list) or len(rows) > _MAX_ENTRIES:
        raise ValueError(f"{label}.forbid must be an array of at most {_MAX_ENTRIES} rules")
    rules: dict[str, LayerRule] = {}
    for index, row in enumerate(rows, 1):
        at = f"{label}.forbid[{index}]"
        if not isinstance(row, Mapping):
            raise ValueError(f"{at} must be a rule table: {row!r}")
        rule_id = row.get("id")
        if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id) or rule_id in rules:
            raise ValueError(f"{at}.id invalid or duplicate rule ID: {rule_id!r}")
        at += f" ({rule_id})"
        if unknown := set(row) - _RULE_FIELDS:
            raise ValueError(f"{at} unknown field {min(unknown)!r}")
        langs = _strings(row, "langs", at)
        for lang in langs:
            if lang not in LAYER_SUPPORTED_LANGS or lang not in enabled_languages:
                error = SchemaError if lang in ("swift", "kotlin") else ValueError
                raise error(f"{at}.langs unsupported or disabled language: {lang!r}")
        if ("to" in row) == ("to_external" in row):
            raise ValueError(f"{at} requires exactly one of to or to_external")
        from_globs = _selectors(row, "from", at)
        to_globs = _selectors(row, "to", at) if "to" in row else ()
        to_external = _strings(row, "to_external", at) if "to_external" in row else ()
        exceptions = _selectors(row, "except_from", at)
        for name in to_external:
            for lang in langs:
                if not is_external_name(lang, name.removesuffix("/**") if lang in ("cpp", "hlsl") else name):
                    raise ValueError(f"{at}.to_external invalid {lang} name: {name!r}")
        dev, waivable = row.get("dev", True), row.get("waivable", False)
        if type(dev) is not bool or ("dev" in row and "rust" not in langs):
            raise ValueError(f"{at}.dev requires a Boolean and rust in langs: {dev!r}")
        if type(waivable) is not bool:
            raise ValueError(f"{at}.waivable requires a Boolean: {waivable!r}")
        reason = row.get("reason")
        if (not _valid_literal(reason) or not reason.strip()
                or "\u2028" in reason or "\u2029" in reason):
            raise ValueError(f"{at}.reason must be a nonblank single line of at most {_MAX_LITERAL_BYTES} bytes")
        for field in ("from_role", "to_role"):
            if field in row and row[field] not in ("runtime", "editor", "tests", "default"):
                raise ValueError(f"{at}.{field} invalid Unity role")
        if any(lang in (*SHADER_LANGS, "csharp") for lang in langs):
            for glob in from_globs + to_globs + exceptions:
                if not engine_path(glob):
                    raise ValueError(f"{at} invalid engine selector: {glob!r}")
        rules[rule_id] = LayerRule(
            rule_id, langs, from_globs, to_globs, to_external, exceptions, dev, reason, waivable,
            from_role=row.get("from_role"), to_role=row.get("to_role"),
        )
    ordered = tuple(rules[key] for key in sorted(rules))
    return ordered, _cpp_config(table, any("cpp" in rule.langs for rule in ordered))


def format_cpp_config(cpp: CppLayerConfig) -> str:
    lines = [
        "[layers.cpp]",
        f"include_roots = {_array(cpp.include_roots, ordered=True)}",
        f"internal_headers = {_array(cpp.internal_headers)}",
        f"external_headers = {_array(cpp.external_headers)}",
    ]
    if cpp.generated_headers:
        lines.append(f"generated_headers = {_array(cpp.generated_headers)}")
    if cpp.uht_generated_headers:
        lines.append("uht_generated_headers = true")
    for profile in sorted(cpp.search, key=lambda item: item.id):
        lines.extend(("", "[[layers.cpp.search]]", f"id = {toml_str(profile.id)}",
                      f"from = {_array(profile.from_globs)}"))
        if profile.quote_roots:
            lines.append(f"quote_roots = {_array(profile.quote_roots, ordered=True)}")
        lines.append(f"include_roots = {_array(profile.include_roots, ordered=True)}")
        if profile.system_roots:
            lines.append(f"system_roots = {_array(profile.system_roots, ordered=True)}")
        if profile.entry_root is not None:
            lines.append(f"entry_root = {toml_str(profile.entry_root)}")
    return "\n".join(lines)


def format_layer_rules(rules: Sequence[LayerRule]) -> str:
    rows: list[str] = []
    for rule in sorted(rules, key=lambda rule: rule.id):
        lines = ["[[layers.forbid]]", f"id = {toml_str(rule.id)}", f"langs = {_array(rule.langs)}",
                 f"from = {_array(rule.from_globs)}"]
        field, values = ("to", rule.to_globs) if rule.to_globs else ("to_external", rule.to_external)
        lines.append(f"{field} = {_array(values)}")
        if rule.from_role:
            lines.append(f"from_role = {toml_str(rule.from_role)}")
        if rule.to_role:
            lines.append(f"to_role = {toml_str(rule.to_role)}")
        if rule.except_from:
            lines.append(f"except_from = {_array(rule.except_from)}")
        if not rule.dev:
            lines.append("dev = false")
        if rule.waivable:
            lines.append("waivable = true")
        lines.append(f"reason = {toml_str(rule.reason)}")
        rows.append("\n".join(lines) + "\n")
    return "\n".join(rows)


def selector_covers(smaller: str, larger: str) -> bool:
    """Prove inclusion using equality, literal membership, or a fixed directory prefix."""
    if smaller == larger:
        return True
    if "*" not in smaller and "?" not in smaller:
        return matches_any_glob(smaller, (larger,))
    if larger == "**":
        return True
    if not larger.endswith("/**"):
        return False
    prefix = larger[:-3]
    if "*" in prefix or "?" in prefix or not smaller.startswith(prefix + "/"):
        return False
    # Every valid suffix either has a consuming segment or ends in a descendant glob.
    return True


def selectors_subset(smaller: Sequence[str], larger: Sequence[str]) -> bool:
    return all(any(selector_covers(left, right) for right in larger) for left in smaller)


def derived_protected_globs(rules: Sequence[LayerRule]) -> tuple[str, ...]:
    return tuple(sorted({selector for rule in rules for selector in rule.except_from}))


def _json_strings(value: str, count: int) -> list[str]:
    try:
        items = json.loads(value)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid compact JSON string array: {value!r}") from exc
    if (
        not isinstance(items, list) or len(items) != count or not all(isinstance(item, str) for item in items)
        or compact_json(items) != value
    ):
        raise ValueError(f"expected canonical JSON array of {count} strings: {value!r}")
    return items


def _validate_key(key: LayerKey) -> None:
    if not _RULE_ID.fullmatch(key.rule):
        raise ValueError(f"invalid rule ID: {key.rule!r}")
    if key.lang not in LAYER_SUPPORTED_LANGS:
        raise ValueError(f"invalid lang: {key.lang!r}")
    if not is_layer_path(key.source):
        raise ValueError(f"invalid source path: {key.source!r}")
    if key.kind == "unresolved":
        form, operand = _json_strings(key.target, 2)
        try:
            size = len(operand.encode("utf-8"))
        except UnicodeError as exc:
            raise ValueError(f"invalid unresolved target: {key.target!r}") from exc
        if (form not in _FORMS[key.lang] or size > MAX_OPERAND_BYTES
                or key.lang in ("cpp", "csharp", *SHADER_LANGS) and not operand.strip()):
            raise ValueError(f"invalid unresolved target: {key.target!r}")
        if form in {"py-load", "js-load"}:
            loader, _ = _json_strings(operand, 2)
            if not loader:
                raise ValueError(f"empty loader name: {key.target!r}")
    elif key.kind == "path":
        if not is_layer_path(key.target):
            raise ValueError(f"invalid target path: {key.target!r}")
    elif key.kind == "external":
        if not is_external_name(key.lang, key.target):
            raise ValueError(f"invalid external target: {key.target!r}")
    else:
        raise ValueError(f"invalid kind: {key.kind!r}")


def parse_layer_edges(rows: Sequence[Mapping[str, object]]) -> frozenset[LayerKey]:
    """Read exact, distinct dependency keys from a baseline layer section."""
    label = ".goodfence/baseline.toml: layer_edge"
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        raise ValueError(f"{label} must be an array of tables")
    keys: set[LayerKey] = set()
    for index, row in enumerate(rows, 1):
        try:
            if not isinstance(row, Mapping):
                raise ValueError(f"expected a table: {row!r}")
            if unknown := set(row).difference(_EDGE_FIELDS):
                raise ValueError(f"unknown field {min(unknown)!r}")
            for field in _EDGE_FIELDS:
                if not isinstance(row.get(field), str):
                    raise ValueError(f"{field} must be a string: {row.get(field)!r}")
            key = LayerKey(*(row[field] for field in _EDGE_FIELDS))
            _validate_key(key)
            if key in keys:
                raise ValueError(f"duplicate key: {key.canonical_json()}")
            keys.add(key)
        except ValueError as exc:
            raise ValueError(f"{label}[{index}]: {exc}") from exc
    return frozenset(keys)


def format_layer_edges(keys: Iterable[LayerKey]) -> str:
    return "\n".join(
        "[[layer_edge]]\n" + "".join(f"{field} = {toml_str(value)}\n"
                                        for field, value in zip(_EDGE_FIELDS, key.as_tuple()))
        for key in sorted(set(keys))
    )


def layer_finding_rule(key: LayerKey) -> str:
    return LAYER_RULE_UNRESOLVED if key.kind == "unresolved" else LAYER_RULE_FORBIDDEN


def _bundle_key_error(key: LayerKey, rules: Mapping[str, LayerRule]) -> str | None:
    rule = rules.get(key.rule)
    if rule is None:
        return f"orphan rule ID {key.rule!r}"
    if key.lang not in rule.langs:
        return f"language {key.lang!r} is outside rule {key.rule!r}"
    if (key.kind == "path" and not rule.to_globs) or (key.kind == "external" and not rule.to_external):
        return f"destination kind {key.kind!r} is incompatible with rule {key.rule!r}"
    return None


def utc_today() -> date:
    """The day on which a waiver is judged. It is the same on every machine and in the native program."""
    return datetime.now(timezone.utc).date()


def parse_layer_waivers(
    rules: Sequence[LayerRule], edges: frozenset[LayerKey], waiver_rows: Sequence[object],
    *, omitted_rules: Sequence[str] = (),
) -> tuple[dict[LayerKey, tuple[str, date, int]], list[str]]:
    """Validate raw or parsed waiver rows and return exact coverage and expiry."""
    by_id = {rule.id: rule for rule in rules}

    def get(row: object, field: str) -> object:
        return row.get(field) if isinstance(row, Mapping) else getattr(row, field, None)

    ids = Counter(wid.strip() for row in waiver_rows if isinstance(wid := get(row, "id"), str))
    coverage: dict[LayerKey, tuple[str, date, int]] = {}
    errors: list[str] = []
    for index, row in enumerate(waiver_rows):
        finding_rule = get(row, "rule")
        if not isinstance(finding_rule, str) or finding_rule.strip() not in LAYER_ALL_RULE_IDS:
            continue
        wid = get(row, "id")
        label = f".goodfence/waivers.toml: waiver[{index + 1}] ({wid!r})"
        try:
            if finding_rule not in (LAYER_RULE_FORBIDDEN, LAYER_RULE_UNRESOLVED):
                raise ValueError(f"invalid or non-waivable rule: {finding_rule!r}")
            if isinstance(row, Mapping) and set(row) != _WAIVER_FIELDS:
                raise ValueError(f"requires exactly id, rule, symbol, reason and expires: {row!r}")
            reason, symbol = get(row, "reason"), get(row, "symbol")
            if not isinstance(wid, str) or not wid.strip() or ids[wid.strip()] != 1:
                raise ValueError(f"blank or duplicate id: {wid!r}")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"reason must be nonblank: {reason!r}")
            if not isinstance(symbol, str):
                raise ValueError(f"symbol requires an exact layer key: {symbol!r}")
            key = LayerKey(*_json_strings(symbol, 5))
            _validate_key(key)
            if key.rule in omitted_rules and key.rule not in by_id:
                continue
            if problem := _bundle_key_error(key, by_id):
                raise ValueError(problem)
            if finding_rule != layer_finding_rule(key) or not by_id[key.rule].waivable:
                raise ValueError(f"symbol is incompatible with waivable rule: {symbol!r}")
            if key in edges or key in coverage:
                raise ValueError(f"duplicate coverage of symbol: {symbol!r}")
            expires = get(row, "expires")
            if not isinstance(row, Mapping) and isinstance(expires, date):
                expires = expires.isoformat()
            if not isinstance(expires, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", expires):
                raise ValueError(f"expires must be YYYY-MM-DD: {expires!r}")
            try:
                expiry = date.fromisoformat(expires)
            except ValueError as exc:
                raise ValueError(f"invalid expires date: {expires!r}") from exc
            coverage[key] = (wid.strip(), expiry, index)
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
    return coverage, errors


def validate_layer_bundle(
    rules: Sequence[LayerRule], edges: frozenset[LayerKey], waiver_rows: Sequence[object],
) -> list[str]:
    by_id = {rule.id: rule for rule in rules}
    errors = [
        f".goodfence/baseline.toml: layer_edge {key.canonical_json()}: {problem}"
        for key in sorted(edges) if (problem := _bundle_key_error(key, by_id))
    ]
    _, waiver_errors = parse_layer_waivers(rules, edges, waiver_rows)
    return errors + waiver_errors
