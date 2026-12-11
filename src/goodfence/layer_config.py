"""Grammar and canonical identities for directed layer policies."""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from datetime import date

from goodfence.config import CONFIG_REL, matches_any_glob, toml_str
from goodfence.model import LayerKey, LayerRule

LAYER_SUPPORTED_LANGS = ("rust", "python", "jsts")
LAYER_RULE_FORBIDDEN = "goodfence-layer-forbidden"
LAYER_RULE_UNRESOLVED = "goodfence-layer-unresolved"
LAYER_RULE_STALE = "goodfence-layer-debt-stale"
LAYER_RULE_INTEGRITY = "goodfence-layer-input-integrity"
LAYER_ALL_RULE_IDS = frozenset({
    LAYER_RULE_FORBIDDEN, LAYER_RULE_UNRESOLVED, LAYER_RULE_STALE, LAYER_RULE_INTEGRITY,
})

_RULE_ID = re.compile(r"[a-z][a-z0-9-]{0,63}")
_DRIVE = re.compile(r"[a-zA-Z]:")
_JS_COMPONENT = r"[a-z0-9][a-z0-9._-]*"
_EXTERNAL = {
    "rust": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*"),
    "python": re.compile(r"[A-Za-z_][A-Za-z0-9_]*"),
    "jsts": re.compile(rf"(?:@{_JS_COMPONENT}/)?{_JS_COMPONENT}"),
}
_FORMS = {
    "rust": frozenset({"cargo-dep", "rust-use", "rust-mod", "rust-path", "rust-include"}),
    "python": frozenset({"py-import", "py-from", "py-load"}),
    "jsts": frozenset({"js-import", "js-export", "js-load"}),
}
_RULE_FIELDS = frozenset({"id", "langs", "from", "to", "to_external", "except_from", "dev", "waivable", "reason"})
_EDGE_FIELDS = ("rule", "lang", "source", "kind", "target")
_WAIVER_FIELDS = frozenset({"id", "rule", "symbol", "reason", "expires"})
_MAX_ENTRIES = 256
_MAX_LITERAL_BYTES = 1024
MAX_OPERAND_BYTES = 8192


def compact_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def _has_control(value: str) -> bool:
    return any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in value)


def is_layer_path(value: str) -> bool:
    """Check concrete path spelling without interpreting filename characters as globs."""
    return (
        not _DRIVE.match(value) and "\\" not in value and not _has_control(value)
        and all(part not in ("", ".", "..") and part == part.strip() for part in value.split("/"))
    )


def is_external_name(lang: str, value: str) -> bool:
    return bool(_EXTERNAL[lang].fullmatch(value))


def _is_selector(value: str) -> bool:
    return (
        is_layer_path(value) and not value.startswith("!") and "[" not in value and "]" not in value
        and all("**" not in part or part == "**" for part in value.split("/"))
    )


def _strings(row: Mapping[str, object], field: str, label: str, *, empty: bool = False) -> tuple[str, ...]:
    values = row.get(field, [] if empty else None)
    if not isinstance(values, list) or (not empty and not values) or len(values) > _MAX_ENTRIES:
        raise ValueError(f"{label}.{field} must be {'an' if empty else 'a nonempty'} array of at most {_MAX_ENTRIES} strings: {values!r}")
    for item in values:
        if not isinstance(item, str) or _has_control(item) or len(item.encode("utf-8")) > _MAX_LITERAL_BYTES:
            raise ValueError(f"{label}.{field} invalid value: {item!r}")
    if len(set(values)) != len(values):
        raise ValueError(f"{label}.{field} contains duplicate values: {values!r}")
    return tuple(sorted(values))


def parse_layer_rules(table: Mapping[str, object], enabled_languages: Sequence[str] | set[str]) -> tuple[LayerRule, ...]:
    """Validate a `[layers]` table and return rules in canonical order."""
    label = f"{CONFIG_REL}: layers"
    if not isinstance(table, Mapping):
        raise ValueError(f"{label} must be a table: {table!r}")
    if unknown := set(table) - {"forbid"}:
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
                raise ValueError(f"{at}.langs unsupported or disabled language: {lang!r}")
        if ("to" in row) == ("to_external" in row):
            raise ValueError(f"{at} requires exactly one of to or to_external")
        from_globs = _strings(row, "from", at)
        to_globs = _strings(row, "to", at) if "to" in row else ()
        to_external = _strings(row, "to_external", at) if "to_external" in row else ()
        exceptions = _strings(row, "except_from", at, empty=True)
        for field, selectors in (("from", from_globs), ("to", to_globs), ("except_from", exceptions)):
            for selector in selectors:
                if not _is_selector(selector):
                    raise ValueError(f"{at}.{field} invalid path selector: {selector!r}")
        for name in to_external:
            for lang in langs:
                if not is_external_name(lang, name):
                    raise ValueError(f"{at}.to_external invalid {lang} name: {name!r}")
        dev, waivable = row.get("dev", True), row.get("waivable", False)
        if type(dev) is not bool or ("dev" in row and "rust" not in langs):
            raise ValueError(f"{at}.dev requires a Boolean and rust in langs: {dev!r}")
        if type(waivable) is not bool:
            raise ValueError(f"{at}.waivable requires a Boolean: {waivable!r}")
        reason = row.get("reason")
        if (not isinstance(reason, str) or not reason.strip() or _has_control(reason)
                or "\u2028" in reason or "\u2029" in reason):
            raise ValueError(f"{at}.reason must be a nonblank single line: {reason!r}")
        rules[rule_id] = LayerRule(rule_id, langs, from_globs, to_globs, to_external, exceptions, dev, reason, waivable)
    return tuple(rules[key] for key in sorted(rules))


def format_layer_rules(rules: Sequence[LayerRule]) -> str:
    def array(values: Sequence[str]) -> str:
        return "[" + ", ".join(toml_str(value) for value in sorted(values)) + "]"

    rows: list[str] = []
    for rule in sorted(rules, key=lambda rule: rule.id):
        lines = ["[[layers.forbid]]", f"id = {toml_str(rule.id)}", f"langs = {array(rule.langs)}",
                 f"from = {array(rule.from_globs)}"]
        field, values = ("to", rule.to_globs) if rule.to_globs else ("to_external", rule.to_external)
        lines.append(f"{field} = {array(values)}")
        if rule.except_from:
            lines.append(f"except_from = {array(rule.except_from)}")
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
        if form not in _FORMS[key.lang] or size > MAX_OPERAND_BYTES:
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
        "[[layer_edge]]\n" + "".join(f"{field} = {toml_str(value)}\n" for field, value in zip(_EDGE_FIELDS, key.as_tuple()))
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
