"""Immutable policy values and shared TOML and path primitives."""

from __future__ import annotations

AUTO_LANGS = ("rust", "python", "cpp", "csharp", "jsts", "mobile")
AUTO_GATE_KEYS = ("rust", "python", "cpp", "csharp", "jsts", "swift", "kotlin")
SHADER_LANGS = ("wgsl", "hlsl", "gdshader")
SCRIPT_LANGS = ("shell", "powershell")
LANG_KEYS = AUTO_LANGS + SHADER_LANGS + SCRIPT_LANGS
GATE_KEYS = AUTO_GATE_KEYS + SHADER_LANGS + SCRIPT_LANGS
CONFIG_REL = ".goodfence/config.toml"
CPP_LAYER_ONLY = frozenset({
    ".inc", ".inl", ".ipp", ".tpp", ".txx", ".tcc", ".hxx", ".h++", ".c++",
    ".cppm", ".ixx", ".ccm", ".cxxm", ".mpp", ".mxx", ".def",
})
_CPP_CACHE = None
_GLOB_CACHE: dict[tuple[str, ...], tuple] = {}


def _cpp_types():
    global _CPP_CACHE
    if _CPP_CACHE is not None: return _CPP_CACHE
    from dataclasses import dataclass, field

    @dataclass(frozen=True, slots=True)
    class CppSearch:
        id: str
        from_globs: tuple[str, ...]
        include_roots: tuple[str, ...]
        quote_roots: tuple[str, ...] = ()
        system_roots: tuple[str, ...] = ()
        entry_root: str | None = None

    @dataclass(frozen=True, slots=True)
    class CppLayerConfig:
        include_roots: tuple[str, ...]
        internal_headers: tuple[str, ...] = ()
        external_headers: tuple[str, ...] = ()
        generated_headers: tuple[str, ...] = field(default=(), kw_only=True)
        uht_generated_headers: bool = field(default=False, kw_only=True)
        search: tuple[CppSearch, ...] = field(default=(), kw_only=True)

    for cls in (CppSearch, CppLayerConfig): cls.__qualname__ = cls.__name__
    _CPP_CACHE = {"CppSearch": CppSearch, "CppLayerConfig": CppLayerConfig}
    return _CPP_CACHE

_LAZY_PATTERNS = {"_RULE_ID": r"[a-z][a-z0-9-]{0,63}", "_DRIVE": r"[a-zA-Z]:",
                  "_ORDINARY_PATH": r"[A-Za-z0-9_-][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*"}

def __getattr__(name):
    if name in ("CppSearch", "CppLayerConfig"): return _cpp_types()[name]
    if name in _LAZY_PATTERNS:
        import re
        pat = re.compile(_LAZY_PATTERNS[name])
        globals()[name] = pat
        return pat
    raise AttributeError(name)


_TOML_ESCAPES = {'"': r'\"', "\\": r"\\", "\b": r"\b", "\t": r"\t", "\n": r"\n", "\f": r"\f", "\r": r"\r"}


def toml_str(value: str) -> str:
    """Quotes a Unicode scalar string as a TOML basic string."""
    parts = ['"']
    for char in value:
        code = ord(char)
        if char in _TOML_ESCAPES:
            parts.append(_TOML_ESCAPES[char])
        elif 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"TOML strings cannot contain surrogate U+{code:04X}")
        elif code > 0xFFFF:
            parts.append(f"\\U{code:08x}")
        elif code < 0x20 or code >= 0x7F:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(char)
    parts.append('"')
    return "".join(parts)


def _strip_leading_dot_slash(path: str) -> str:
    """Strip relative prefixes from a POSIX path, preserving literal backslashes."""
    while path.startswith("./"):
        path = path[2:]
    return path


def _compile_globs(globs):
    """Compile simple path alternatives together. General globstars use the DP matcher."""
    if (cached := _GLOB_CACHE.get(globs)) is not None:
        return cached
    if sum(map(len, globs)) > 8192 or len(globs) > 256:
        return _GLOB_CACHE.setdefault(globs, (None, frozenset(), (), False, globs))
    exact, prefixes, alternatives, general, match_all = set(), [], [], [], False
    for pattern in dict.fromkeys(globs):
        cleaned = _strip_leading_dot_slash(pattern).rstrip("/")
        if cleaned == "**":
            match_all = True
        elif not any(ch in cleaned for ch in "*?["):
            exact.add(cleaned)
        elif cleaned.endswith("/**") and not any(ch in cleaned[:-3] for ch in "*?["):
            prefixes.append(cleaned[:-2])
        else:
            parts = cleaned.split("/")
            prefix = r"(?:.*/)?" if parts[0] == "**" and len(parts) > 1 else ""
            suffix = r"/[^/].*" if parts[-1] == "**" and len(parts) > 1 else ""
            body = parts[bool(prefix):len(parts) - bool(suffix)]
            if not body or any("[" in p or "?" in p or p.count("*") > 1 for p in body):
                general.append(pattern)
                continue
            import re
            literal = "/".join(re.escape(p).replace(r"\*", "[^/]*") for p in body)
            alternatives.append(prefix + literal + suffix)
    match = None
    if alternatives:
        import re
        match = re.compile("|".join(alternatives), re.DOTALL).fullmatch
    res = (match, frozenset(exact), tuple(prefixes), match_all, tuple(general))
    if len(_GLOB_CACHE) >= 512:
        _GLOB_CACHE.clear()
    _GLOB_CACHE[globs] = res
    return res

def _match_glob_pattern(rel: str, pattern: str) -> bool:
    if pattern == "**":
        return True
    segments = _strip_leading_dot_slash(rel).split("/")
    parts = _strip_leading_dot_slash(pattern).rstrip("/").split("/")
    matched = [True] + [False] * len(segments)
    for pos, part in enumerate(parts):
        if part == "**":
            if pos > 0 and pos == len(parts) - 1:
                return any(prefix and seg for prefix, seg in zip(matched, segments))
            for i in range(1, len(matched)):
                matched[i] = matched[i] or matched[i - 1]
        elif "*" in part or "?" in part or "[" in part:
            import fnmatch, re
            pat = re.sub(r"\[(\^?)(\]?[^]]+\]|\]\])", lambda m: "[" + ("!" if m[1] else "") + m[2], part) if "[" in part else part
            matched = [False] + [prefix and fnmatch.fnmatchcase(seg, pat) for prefix, seg in zip(matched, segments)]
        else:
            matched = [False] + [prefix and seg == part for prefix, seg in zip(matched, segments)]
    return matched[-1]

def guard_key(path: str) -> str:
    import unicodedata
    return unicodedata.normalize("NFKC", path).casefold()

def matches_guard(rel: str, globs: tuple[str, ...]) -> bool:
    return bool(globs) and matches_any_glob(guard_key(rel), tuple(map(guard_key, globs)))

def matches_any_glob(rel: str, globs: tuple[str, ...]) -> bool:
    if not globs:
        return False
    match, exact, prefixes, match_all, general = _compile_globs(tuple(globs))
    if match_all:
        return True
    norm = _strip_leading_dot_slash(rel)
    if norm in exact or (prefixes and any(norm.startswith(p) and len(norm) > len(p) and norm[len(p)] != "/" for p in prefixes)):
        return True
    return (match is not None and match(norm) is not None) or (bool(general) and any(_match_glob_pattern(rel, g) for g in general))

_MAX_ENTRIES, _MAX_LITERAL_BYTES = 256, 1024

def _has_drive(value: str) -> bool:
    return len(value) >= 2 and value[1] == ":" and value[0].isascii() and value[0].isalpha()

def _has_control(value: str) -> bool:
    if value.isascii():
        return not value.isprintable()
    import unicodedata
    return any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in value)

def is_layer_path(value: str) -> bool:
    """Check concrete path spelling without interpreting filename characters as globs."""
    return (not _has_drive(value) and "\\" not in value and not _has_control(value)
            and all(part not in ("", ".", "..") and part == part.strip() for part in value.split("/")))

def _is_selector(value: str) -> bool:
    return (is_layer_path(value) and not value.startswith("!") and "[" not in value and "]" not in value
            and all("**" not in part or part == "**" for part in value.split("/")))

def _valid_literal(value: object) -> bool:
    return isinstance(value, str) and not _has_control(value) and len(value.encode("utf-8")) <= _MAX_LITERAL_BYTES

def _strings(row: Mapping[str, object], field: str, label: str, *, empty: bool = False, ordered: bool = False) -> tuple[str, ...]:
    values = row.get(field, [] if empty else None)
    if not isinstance(values, list) or (not empty and not values) or len(values) > _MAX_ENTRIES:
        article = "an" if empty else "a nonempty"
        raise ValueError(f"{label}.{field} must be {article} array of at most {_MAX_ENTRIES} strings: {values!r}")
    for item in values:
        if not _valid_literal(item):
            raise ValueError(f"{label}.{field} invalid value: {item!r}")
    if len(set(values)) != len(values):
        raise ValueError(f"{label}.{field} contains duplicate values: {values!r}")
    return tuple(values) if ordered else tuple(sorted(values))

def _selectors(row: Mapping[str, object], field: str, label: str, *, empty: bool = False) -> tuple[str, ...]:
    values = _strings(row, field, label, empty=empty or field == "except_from")
    for selector in values:
        if not _is_selector(selector):
            raise ValueError(f"{label}.{field} invalid path selector: {selector!r}")
    return values

def _roots(row: Mapping[str, object], field: str, label: str) -> tuple[str, ...]:
    roots = _strings(row, field, label, empty=True, ordered=True)
    for root in roots:
        if root != "." and (not is_layer_path(root) or any(c in root for c in "*?[]") or {".git", ".goodfence"}.intersection(root.split("/"))):
            raise ValueError(f"{label}.{field} invalid root: {root!r}")
    return roots

def _array(values: Sequence[str], *, ordered: bool = False) -> str:
    return "[" + ", ".join(map(toml_str, values if ordered else sorted(values))) + "]"


def engine_path(value: str) -> bool:
    """Extra component restrictions for engine roots and selectors."""
    return all(part not in (".git", ".goodfence") and not _has_drive(part) for part in value.split("/"))

def package_name(value: str) -> bool:
    return value.isidentifier() and value not in {"package", "self", "super"}

def shader_header(value: str) -> bool:
    import re
    return all(part not in {".", "..", ".git", ".goodfence"} and re.fullmatch(r"[A-Za-z0-9_+.-]+", part)
               for part in value.removeprefix("/").split("/"))

def namespace_name(value: str) -> bool:
    return all(part.isidentifier() for part in value.split("."))

def assembly_name(value: str) -> bool:
    return (bool(value) and value == value.strip() and value not in {".", "..", ".git", ".goodfence"}
            and not _has_control(value) and not any(c in value for c in '/\\:*?"<>|[]'))

def dll_name(value: str) -> bool:
    return value.endswith(".dll") and assembly_name(value[:-4])


class SchemaError(ValueError):
    """Unsupported policy input that must return the configuration-error status."""


class ConfigDiagnostic(str):
    """Preserve the schema error classification through policy loading."""
