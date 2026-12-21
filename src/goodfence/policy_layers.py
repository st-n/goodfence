"""Semantic policy comparisons and protected path partitions."""

from dataclasses import fields, replace
from hashlib import sha256
import re
import tomllib

from goodfence.config import CONFIG_REL, SHADER_LANGS, GoodfenceConfig
from goodfence.config_values import matches_guard
from goodfence.layer_config import LAYER_RULE_INTEGRITY, compact_json, selectors_subset
from goodfence.model import Finding, LayerRule

_RULE_FIELDS = {
    "id", "langs", "from_globs", "to_globs", "to_external", "except_from", "dev", "waivable",
    "from_role", "to_role", "reason",
}
_CONFIG_FIELDS = {
    "mode", "target", "languages", "exclude_dirs", "generated_globs", "vendor_globs", "protected_globs",
    "warn_lines", "fail_lines", "cycles_gate", "compression", "cpp", "engine", "layer_rules", "cargo_lock", "test_integrity", "ci", "reason",
}
_MISSING = object()
RESOLVERS = ("cpp", "csharp", *SHADER_LANGS)


def _differences(old, new, handled):
    """Compare the union, including new subclass fields and fields excluded from equality."""
    left = {f.name: getattr(old, f.name) for f in fields(old) if f.name not in handled}
    right = {f.name: getattr(new, f.name) for f in fields(new) if f.name not in handled}
    return sorted(name for name in left.keys() | right.keys()
                  if left.get(name, _MISSING) != right.get(name, _MISSING))


def config_remainder(old: GoodfenceConfig, new: GoodfenceConfig) -> list[str]:
    return _differences(old, new, _CONFIG_FIELDS)


def unlayered_scan_matches(old: GoodfenceConfig, new: GoodfenceConfig) -> bool:
    return not _differences(old, new, {"reason", "cargo_lock", "ci"})


def resolver_changes(old: GoodfenceConfig, new: GoodfenceConfig) -> list[str]:
    changes = _differences(old.engine, new.engine, {"reason"})
    if old.cpp != new.cpp:
        changes.append("cpp")
    return changes


def resolver_equal(old: GoodfenceConfig, new: GoodfenceConfig, lang: str) -> bool:
    """Only a known, unchanged resolver can confer edge retirement credit."""
    if lang not in (*RESOLVERS, "rust", "python", "jsts"):
        return False
    changes = resolver_changes(old, new)
    return not config_remainder(old, new) and all(name != lang and name in RESOLVERS for name in changes)


def scan_rules_match(old: LayerRule, new: LayerRule) -> bool:
    """A scan also reports exact selector spellings, unlike semantic retirement credit."""
    return not _differences(old, new, {"reason", "waivable"})


def _diff_layer_rules(
    old: GoodfenceConfig, new: GoodfenceConfig, loosened: list[str], tightened: list[str],
) -> None:
    before, after = ({rule.id: rule for rule in cfg.layer_rules} for cfg in (old, new))
    for rid in sorted(before.keys() | after.keys()):
        label = f"layers.forbid `{rid}`"
        if rid not in before:
            tightened.append(f"{label} added")
            continue
        if rid not in after:
            loosened.append(f"{label} removed")
            continue
        b, a = before[rid], after[rid]
        for name in _differences(b, a, _RULE_FIELDS):
            loosened.append(f"{label}.{name} changed")
        for name in ("from_role", "to_role"):
            value = getattr(a, name)
            if value != getattr(b, name):
                (tightened if value is None else loosened).append(f"{label}.{name} changed")
        for field, old_values, new_values, subset, reverse in (
            ("langs", b.langs, a.langs, None, False),
            ("from", b.from_globs, a.from_globs, selectors_subset, False),
            ("except_from", b.except_from, a.except_from, selectors_subset, True),
            ("to", b.to_globs, a.to_globs, selectors_subset, False),
            ("to_external", b.to_external, a.to_external,
             selectors_subset if {"cpp", "hlsl"}.intersection(b.langs + a.langs) else None, False),
        ):
            if old_values == new_values:
                continue
            if field in ("to", "to_external") and bool(b.to_globs) != bool(a.to_globs):
                if field == "to":
                    loosened.append(f"{label} destination kind changed (to vs to_external)")
                continue
            old_in_new = subset(old_values, new_values) if subset else set(old_values) <= set(new_values)
            new_in_old = subset(new_values, old_values) if subset else set(new_values) <= set(old_values)
            field_label = f"{label}.{field}"
            if old_in_new and not new_in_old:
                (loosened if reverse else tightened).append(f"{field_label} widened")
            elif new_in_old and not old_in_new:
                (tightened if reverse else loosened).append(f"{field_label} narrowed")
            elif not old_in_new and not new_in_old:
                loosened.append(f"{field_label} changed (inclusion unproved)" if subset else f"{field_label} narrowed")
                added_side, prior_side = (old_values, new_values) if reverse else (new_values, old_values)
                if not subset or any(
                    "*" not in value and "?" not in value and not subset((value,), prior_side)
                    for value in added_side
                ):
                    tightened.append(f"{field_label} {'narrowed' if reverse else 'widened'}")
        if b.dev != a.dev:
            (tightened if a.dev else loosened).append(f"{label}.dev changed to {str(a.dev).lower()}")
        if b.waivable != a.waivable:
            (loosened if a.waivable else tightened).append(f"{label}.waivable changed to {str(a.waivable).lower()}")


def layer_rules_equivalent(old: LayerRule, new: LayerRule) -> bool:
    """Ignore reason and waiver eligibility for scan reuse and edge retirement."""
    loosened: list[str] = []
    tightened: list[str] = []
    if _differences(old, new, _RULE_FIELDS):
        return False
    before = GoodfenceConfig(layer_rules=(replace(old, waivable=False),))
    after = GoodfenceConfig(layer_rules=(replace(new, waivable=False),))
    _diff_layer_rules(before, after, loosened, tightened)
    return not loosened and not tightened


def _changed_paths(entries: list[tuple[str, str, str]]) -> set[str]:
    return {p for st, old, new in entries for p in ((old, new) if st.startswith("R") else (new,))}


def _protected_changes(
    touched: set[str], target_guard: tuple[str, ...], proposed_exceptions: tuple[str, ...],
    *, match=matches_guard,
) -> tuple[list[Finding], list[str]]:
    partitions = [target_guard] if target_guard else []
    if set(proposed_exceptions) - set(target_guard):
        partitions.append(tuple(dict.fromkeys((*target_guard, *proposed_exceptions))))
    mixed: list[Finding] = []
    notices: set[str] = set()
    for guard in partitions:
        protected = sorted(p for p in touched if match(p, guard))
        if len(protected) < len(touched):
            mixed.extend(
                Finding(
                    "HARD FAIL", "goodfence-policy-mixed", path, 1, "protected-path",
                    "separate change containing only protected paths",
                    f"changed with {len(touched) - len(protected)} unprotected path(s)",
                    "paths matching `protected_globs` cannot be combined with other changes",
                    anchor=f"protected\x00{path}",
                )
                for path in protected
            )
        else:
            notices.update(f"[OWNER REVIEW REQUIRED] protected path changed: {path}" for path in protected)
    return mixed, sorted(notices)


def authority_languages(cfg: GoodfenceConfig) -> set[str]:
    return {lang for rule in cfg.layer_rules for lang in rule.langs if lang in RESOLVERS}


def malformed_authority(text: str) -> set[str]:
    """Recover engine labels even when the policy cannot be decoded or parsed."""
    try:
        table = tomllib.loads(text).get("layers")
    except (ValueError, RecursionError):
        table = None
    if isinstance(table, dict):
        found = set(RESOLVERS).intersection(table)
        if "from_role" in table or "to_role" in table:
            found.add("csharp")
        rows = table.get("forbid", [])
        for row in rows if isinstance(rows, list) else [rows]:
            if isinstance(row, dict):
                if "from_role" in row or "to_role" in row:
                    found.add("csharp")
                langs = row.get("langs", [])
                for lang in langs if isinstance(langs, list) else [langs]:
                    if lang in RESOLVERS:
                        found.add(lang)
        return found
    # Recognize quoted keys, dotted tables, inline assignments and incomplete arrays.
    found = set()
    for match in re.finditer(r"""\blangs["']?\s*=\s*(\[[^\]]*|["']\w+["'])""", text):
        found.update(set(RESOLVERS).intersection(re.findall(r"""["'](\w+)["']""", match[1])))
    for lang in RESOLVERS:
        if re.search(rf"""\blayers["']?\s*\.\s*["']?{lang}\b|\b{lang}["']?\s*=""", text):
            found.add(lang)
    if re.search(r"""\b(?:from|to)_role["']?\s*=""", text):
        found.add("csharp")
    return found


_UNITY_ROOTS = ("Assets/**", "Packages/**")


def _managed_rule(suffix, reason, *, role=None, external=()):
    return LayerRule(
        "unity-runtime-no-" + suffix, ("csharp",), _UNITY_ROOTS, _UNITY_ROOTS if role else (), external,
        (), True, f"Runtime code cannot depend on {reason}.", from_role="runtime", to_role=role,
    )


UNITY_RULES = (
    _managed_rule("editor", "editor code", role="editor"),
    _managed_rule("editor-sdk", "editor APIs", external=("asm:UnityEditor", "ns:UnityEditor")),
    _managed_rule("test-sdk", "test APIs", external=(
        "asm:UnityEditor.TestRunner", "asm:UnityEngine.TestRunner", "dll:nunit.framework.dll", "ns:NUnit",
    )),
    _managed_rule("tests", "test code", role="tests"),
)


def unity_rules(cfg: GoodfenceConfig) -> tuple[LayerRule, ...]:
    return tuple(rule for rule in cfg.layer_rules if rule.id.startswith("unity-"))


_RECEIPT = "# goodfence-unity-transition-sha256="


def _metadata(path: str, *, repair=False) -> bool:
    # A repair may itself correct the case of an invalid descriptor suffix.
    name = path.lower() if repair else path
    return path == "Packages/manifest.json" or (
        path.startswith(("Assets/", "Packages/")) and name.endswith((".asmdef", ".asmref", ".meta"))
    )


def unity_transition(
    target: str, rows: tuple, entries: list[tuple[str, str, str]], policy_files: set[str],
    original: str | None, proposed: str | None, *, repair: bool, policy_edit: bool,
) -> tuple[list[Finding], list[str]]:
    """Admit only the measured exception. All other policy checks still apply."""
    if not rows and not repair:
        return [], []
    touched = _changed_paths(entries) - policy_files
    moved = {(old, new) for old, new, *_ in rows if old != new and old.lower().endswith(".cs")}
    for status, old, new in entries:
        if status == "R100" and (old, new) in moved:
            touched.difference_update((old, new))
    mixed = Finding(
        "HARD FAIL", "goodfence-policy-mixed", CONFIG_REL, 1, "unity-transition",
        "isolated Unity metadata change", "unrelated changes",
        "Separate Unity ownership changes from other policy and source edits.", anchor="unity-transition",
    )
    if repair:
        if policy_files or original != proposed or not touched or not all(_metadata(p, repair=True) for p in touched):
            return [mixed], []
        return [], ["[OWNER REVIEW REQUIRED] isolated repair of invalid Unity metadata"]
    if policy_edit or policy_files - {CONFIG_REL} or not all(map(_metadata, touched)):
        return [mixed], []

    payload = compact_json(("unity-transition/1", target, rows)).encode("ascii")
    expected = _RECEIPT + sha256(payload).hexdigest()
    first, _, body = (original or "").partition("\n")
    if not re.fullmatch(_RECEIPT + r"[a-f0-9]{64}\r?", first):
        body = original
    line, separator, rest = (proposed or "").partition("\n")
    if line.removesuffix("\r") != expected or not separator or proposed == original:
        return [Finding(
            "HARD FAIL", LAYER_RULE_INTEGRITY, CONFIG_REL, 1, "unity-transition", expected,
            "missing, malformed or stale Unity transition receipt",
            "Put the expected receipt on the first line of config.toml.", anchor="unity-transition",
        )], []
    if rest != body:
        return [mixed], []
    return [], [
        f"[OWNER REVIEW REQUIRED] Unity role loss {old!r} -> {new!r} source={source} destination={dest}"
        for old, new, source, dest in rows
    ]


DEFAULT_WARN_LINES = 1200
DEFAULT_HARD_FAIL_LINES = 2500


def evaluate_file_sizes(
    file_line_counts: dict[str, int],
    *,
    warn_lines: int = DEFAULT_WARN_LINES,
    hard_fail_lines: int = DEFAULT_HARD_FAIL_LINES,
) -> list[Finding]:
    """Checks source files against soft warning and hard-fail line-count backstops."""
    findings: list[Finding] = []
    for rel, lines in sorted(file_line_counts.items()):
        if lines > hard_fail_lines:
            findings.append(Finding(
                "HARD FAIL", "goodfence-file-size-limit", rel, 1, rel, f"<= {hard_fail_lines} lines",
                f"{lines} lines", "split along real stage seams instead of growing monoliths", anchor=f"{rel}\x00fail",
            ))
        elif lines > warn_lines:
            findings.append(Finding(
                "WARN", "goodfence-file-size-warn", rel, 1, rel, f"<= {warn_lines} lines",
                f"{lines} lines", "approaching hard-fail file-size limit", anchor=f"{rel}\x00warn",
            ))
    return findings
PY_PREFIX_KW = frozenset("return raise yield await assert if elif else for in while with and or not lambda del as".split())
def read_py_callee(toks, start: int, limit: int, closes: dict[int, int], canon):
    frames, cur, hi = [], start, limit
    while cur < hi and toks[cur].raw == "(":
        if (cp := closes.get(cur)) is None or cp >= hi: return None
        frames.append((cp, hi)); cur, hi = cur + 1, cp
    if cur >= hi or toks[cur].kind != "IDENT": return None
    names, pos = [canon(toks[cur].raw)], cur + 1
    if names[0] == "super" and pos < hi and toks[pos].raw == "(" and (cp := closes.get(pos)) is not None and cp < hi: pos = cp + 1
    while True:
        while pos + 1 < hi and toks[pos].raw == "." and toks[pos + 1].kind == "IDENT": names.append(canon(toks[pos + 1].raw)); pos += 2
        if not frames: return tuple(names), pos
        if pos != (f := frames.pop())[0]: return None
        pos, hi = f[0] + 1, f[1]
def has_allow_module_level_true(args, canon) -> bool:
    start, d = 0, 0
    for k in range(len(args) + 1):
        if k < len(args):
            d += (args[k].raw in ("(", "[", "{")) - (d > 0 and args[k].raw in (")", "]", "}"))
            if d or args[k].raw != ",": continue
        p = args[start:k]
        if len(p) == 3 and p[0].kind == "IDENT" and canon(p[0].raw) == "allow_module_level" and p[1].raw == "=" and p[2].kind == "IDENT" and canon(p[2].raw) == "True": return True
        start = k + 1
    return False
