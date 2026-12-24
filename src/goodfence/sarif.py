"""Deterministic SARIF 2.1.0 emitter with stable `goodfence/v1` fingerprints and emitter-side merge."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any
from urllib.parse import quote_from_bytes

from goodfence import __version__
from goodfence.agent.safeio import UnsafePathError, _identity, _replace_at, safe_write_output_file
from goodfence.cycles import format_scc
from goodfence.git_io import _admin_hint, _nearest_worktree
from goodfence.layers import evaluate_layers, layer_stale_keys
from goodfence.lease import LEASE_RULES, LeaseInputError, LeasedOutput, serialize_lease_path
from goodfence.model import CloneFamily, CycleSummary, Finding, LayerKey, LayerMeasurement, LayerRule, ScanSnapshot
from goodfence.review.storage import follow_links
from goodfence.terminal import safe_display_text as safe_display_text

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"
FINGERPRINT_KEY = "goodfence/v1"
_FINGERPRINT_PREFIX = "goodfence-fp/1"
_SCRIPT_ERRORS = {
    "goodfence-gate-bypass-added": "Script masks a gate failure",
    "goodfence-ci-gate-removed": "CI workflow, Makefile, or package.json removed a gate",
    "goodfence-ci-required-missing": "Required CI command is not invoked by any active workflow step",
    "goodfence-script-suppression-widened": "Script lint suppression coverage increased",
    "goodfence-parse-limit": "Script could not be scanned completely",
    "goodfence-function-size-limit": "Script function exceeds its line limit",
    "goodfence-test-gutted": "Test body is empty, tautological, or guarded by a constant-false branch",
    "goodfence-test-surface-dropped": "Package active test or assertion count dropped below baseline floor",
    "goodfence-test-oracle-touched": "Oracle or golden files changed alongside non-oracle edits",
    "goodfence-test-unexecuted": "Declared active test was missing from JUnit execution report",
}
_ADVISORIES = {
    "goodfence-function-size-warn": "Script function approaches its line limit",
    "goodfence-gate-trap-warn": "Error trap may mask a gate failure",
    "goodfence-file-compression": "Changed file shows possible line compression",
    "goodfence-compression-unavailable": "Compression comparison unavailable or incomplete",
}


def _rule_metadata(rule: str) -> dict[str, Any]:
    if rule in _SCRIPT_ERRORS:
        return {"id": rule, "shortDescription": {"text": _SCRIPT_ERRORS[rule]},
                "defaultConfiguration": {"level": "error"}}
    if rule not in _ADVISORIES:
        return {"id": rule}
    return {"id": rule, "shortDescription": {"text": _ADVISORIES[rule]},
            "defaultConfiguration": {"level": "warning"}}


def effective_anchor(finding: Finding) -> str:
    """Returns producer-supplied `finding.anchor`, or fallback `file\\0symbol\\0expected`."""
    if finding.anchor:
        return finding.anchor
    return f"{finding.file}\x00{finding.symbol}\x00{finding.expected}"


def compute_fingerprint(rule: str, anchor: str) -> str:
    """Computes `sha256('goodfence-fp/1\\0' + rule + '\\0' + anchor)`."""
    payload = _identity_bytes(f"{_FINGERPRINT_PREFIX}\x00{rule}\x00{anchor}")
    return hashlib.sha256(payload).hexdigest()


def _to_relative_posix(path_str: str) -> str:
    norm = path_str.replace("\\", "/") if os.name == "nt" else path_str
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    return norm or "."


def _encode_artifact_uri(path_str: str) -> str:
    return quote_from_bytes(_identity_bytes(path_str), safe=b"/")


def _identity_bytes(text: str) -> bytes:
    try:
        return text.encode("utf-8", errors="surrogateescape")
    except UnicodeEncodeError:
        return b"".join(bytes((ord(ch) - 0xDC00,)) if 0xDC80 <= ord(ch) <= 0xDCFF
                        else ch.encode("utf-8", errors="surrogatepass") for ch in text)


def _json_finding(finding: Finding) -> dict[str, Any]:
    row = finding.to_dict()
    if finding.rule in LEASE_RULES:
        row["file"] = serialize_lease_path(finding.file)
    return row


def _format_finding_message(f: Finding) -> str:
    base = f"{safe_display_text(f.symbol)}: expected {safe_display_text(f.expected)}, actual {safe_display_text(f.actual)}"
    return f"{base} ({safe_display_text(f.detail)})" if f.detail else base


def _level_of(severity: str) -> str:
    return "error" if severity == "HARD FAIL" else "warning"


def build_sarif_log(
    findings: Sequence[Finding] = (),
    *,
    notices: Sequence[str] = (),
    fatal_error: str | None = None,
    tool_version: str = __version__,
) -> dict[str, Any]:
    """Builds a deterministic, timestamp-free SARIF 2.1.0 log dict.

    When `fatal_error` is set, emits an empty `results` array and `invocations[0].executionSuccessful = False`
    with one `toolExecutionNotifications` entry. Otherwise merges any findings sharing `(rule, anchor)`.
    """
    if fatal_error is not None:
        return {
            "$schema": SARIF_SCHEMA,
            "version": SARIF_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "goodfence",
                            "version": tool_version,
                            "rules": [],
                        }
                    },
                    "invocations": [
                        {
                            "executionSuccessful": False,
                            "toolExecutionNotifications": [
                                {
                                    "level": "error",
                                    "message": {"text": safe_display_text(fatal_error)},
                                }
                            ],
                        }
                    ],
                    "results": [],
                }
            ],
        }

    grouped: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        grouped[(finding.rule, effective_anchor(finding))].append(finding)

    results: list[dict[str, Any]] = []
    rule_ids: set[str] = set()

    for (rule, anchor), group in grouped.items():
        rule_ids.add(rule)
        level = "error" if any(_level_of(f.severity) == "error" for f in group) else "warning"
        messages = sorted({_format_finding_message(f) for f in group})
        locs = sorted((_to_relative_posix(f.file), max(1, int(f.line))) for f in group)
        first_path, first_line = locs[0]
        fp = compute_fingerprint(rule, anchor)
        results.append(
            {
                "ruleId": rule,
                "level": level,
                "message": {"text": "; ".join(messages)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": _encode_artifact_uri(first_path),
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": first_line,
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    FINGERPRINT_KEY: fp,
                },
            }
        )

    results.sort(
        key=lambda r: (
            0 if r["level"] == "error" else 1,
            r["ruleId"],
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            r["locations"][0]["physicalLocation"]["region"]["startLine"],
            r["partialFingerprints"][FINGERPRINT_KEY],
        )
    )

    invocation: dict[str, Any] = {"executionSuccessful": True}
    if notices:
        invocation["toolExecutionNotifications"] = [
            {"level": "note", "message": {"text": safe_display_text(notice)}} for notice in notices
        ]

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "goodfence",
                        "version": tool_version,
                        "rules": [_rule_metadata(rid) for rid in sorted(rule_ids)],
                    }
                },
                "invocations": [invocation],
                "results": results,
            }
        ],
    }


def format_sarif(
    findings: Sequence[Finding] = (),
    *,
    notices: Sequence[str] = (),
    fatal_error: str | None = None,
    tool_version: str = __version__,
) -> str:
    """Serializes a deterministic SARIF 2.1.0 JSON string with trailing newline."""
    log = build_sarif_log(findings, notices=notices, fatal_error=fatal_error, tool_version=tool_version)
    return json.dumps(log, indent=2) + "\n"


def report_path(path: Path, root: Path, *, foreign: bool = True) -> Path:
    """Resolve a report path. A symlink in `root`, its Git worktree or an outer one of the same project is refused."""
    real, links = follow_links(path, foreign=foreign)
    if not links:
        return real
    folder, root_links = follow_links(root)
    project = {_identity(folder.stat())} if folder.is_dir() else set()
    todo = [next(p for p in (folder, *folder.parents) if p.is_dir()), *(link.parent for link in root_links)]
    while todo:
        if top := _nearest_worktree(todo.pop()):
            project.add(_identity(top.stat()))
            admin = _admin_hint(top / ".git", b"gitdir: ")
            outer = _nearest_worktree(top.parent) if admin else None
            outer_admin = outer and (_admin_hint(outer / ".git", b"gitdir: ") or (outer / ".git").resolve())
            if outer and admin.is_relative_to(_admin_hint(outer_admin / "commondir") or outer_admin):
                todo.append(outer)
    for link in links:
        if project & {_identity(parent.stat()) for parent in link.parents}:
            raise UnsafePathError(f"refusing symlink of the checked project: {link}")
    return real


def _publish_output(text: str, output_path: Path | LeasedOutput | None) -> bool:
    """Writes `text` to stdout or atomically to `output_path` (refusing symlinks/dirs/special files)."""
    if output_path is None:
        sys.stdout.write(text)
        return True
    if isinstance(output_path, LeasedOutput):
        try:
            output_path.verify()
            _replace_at(
                output_path.parent_fd,
                output_path.name,
                text.encode("utf-8"),
                output_path.mode,
                before_replace=output_path.verify,
            )
        except (LeaseInputError, UnsafePathError, OSError) as exc:
            print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
            return False
        return True
    try:
        safe_write_output_file(output_path, text)
    except (UnsafePathError, OSError) as exc:
        print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
        return False
    return True


def _emit_error(
    message: str,
    *,
    exit_code: int,
    as_json: bool = False,
    fmt: str | None = None,
    output_path: Path | None = None,
) -> int:
    eff_fmt = fmt or ("json" if as_json else "text")
    if eff_fmt == "sarif":
        if not _publish_output(format_sarif(fatal_error=message), output_path):
            return 2
        return exit_code
    if eff_fmt == "json":
        text = json.dumps({"ok": False, "error": message, "hard_fail": 0, "warn": 0, "findings": []}, indent=2) + "\n"
        if not _publish_output(text, output_path):
            return 2
    else:
        text = f"ERROR: {safe_display_text(message)}\n"
        if output_path is None:
            sys.stderr.write(text)
        elif not _publish_output(text, output_path):
            return 2
    return exit_code


def _emit_check_result(
    findings: list[Finding],
    waived_notes: list[str],
    advisory_banner: list[str],
    *,
    notices: list[str] | None = None,
    mode: str,
    policy_digest: str = "",
    meta: dict[str, Any] | None = None,
    as_json: bool = False,
    fmt: str | None = None,
    output_path: Path | None = None,
) -> int:
    eff_fmt = fmt or ("json" if as_json else "text")
    hard_fails = [f for f in findings if f.severity == "HARD FAIL"]
    warns = [f for f in findings if f.severity == "WARN"]
    notice_list = notices or []
    if eff_fmt == "sarif":
        if not _publish_output(format_sarif(findings, notices=notice_list), output_path):
            return 2
        return 1 if hard_fails else 0
    if eff_fmt == "json":
        payload: dict[str, Any] = {
            "ok": len(hard_fails) == 0,
            "mode": mode,
            "policy_digest": policy_digest,
            "hard_fail": len(hard_fails),
            "warn": len(warns),
            "waived": waived_notes,
            "notices": notice_list,
            "advisory": advisory_banner,
            "findings": [_json_finding(f) for f in findings],
        }
        if meta:
            payload.update(meta)
        if not _publish_output(json.dumps(payload, indent=2) + "\n", output_path):
            return 2
        return 1 if hard_fails else 0

    lines = [safe_display_text(line) for line in (*advisory_banner, *notice_list)]
    status = "FAIL" if hard_fails else "OK"
    lines.append(f"goodfence check: {status} (hard_fail={len(hard_fails)}, warn={len(warns)}, waived={len(waived_notes)})")
    for note in waived_notes:
        lines.append(f"  {safe_display_text(note)}")
    if findings:
        for f in findings:
            lines.append(f"  {safe_display_text(f.severity)}  {safe_display_text(f.rule)}  {safe_display_text(f.file)}:{f.line}")
            fields = (("symbol", f.symbol), ("expected", f.expected), ("actual", f.actual), ("note", f.detail))
            lines.extend(f"    {name + ':':<9} {safe_display_text(value)}" for name, value in fields if value)
    if not _publish_output("\n".join(lines) + "\n", output_path):
        return 2
    return 1 if hard_fails else 0


def _emit_report(
    snap: ScanSnapshot, families: list[CloneFamily], cycles: dict[str, CycleSummary], detector: str,
    *, as_json: bool, layers: dict[str, Any] | None = None,
) -> int:
    status = int(layers is not None and layers["status"] == "invalid")
    largest = sorted(snap.file_line_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:15]
    supp_hotspots = sorted(((k, v) for k, v in snap.suppression_counts.items() if v > 0), key=lambda kv: (-kv[1], kv[0]))
    file_counts = {lang: len(files) for lang, files in sorted(snap.files_by_lang.items())}
    unresolved_edges = {pkg: c.unresolved_edges for pkg, c in sorted(cycles.items()) if c.unresolved_edges > 0}

    if as_json:
        payload = {
            "files_by_lang": file_counts,
            "total_files": sum(file_counts.values()),
            "unresolved_edges": unresolved_edges,
            "detector": detector,
            "clone_families": [{"id": f.id, "tokens": f.tokens, "members": list(f.members)} for f in families],
            "cycles": {
                pkg: {
                    "lang": c.lang,
                    "modules": c.modules,
                    "in_cycle": c.in_cycle,
                    "unresolved_edges": c.unresolved_edges,
                    "sccs": [list(s) for s in c.sccs],
                }
                for pkg, c in cycles.items()
            },
            "suppressions": dict(supp_hotspots),
            "largest_files": [{"file": f, "lines": n} for f, n in largest],
        }
        if layers is not None:
            payload["layers"] = layers
        print(json.dumps(payload, indent=2))
        return status

    print("goodfence report")
    fc_s = ", ".join(f"{lang}={cnt}" for lang, cnt in file_counts.items()) or "none"
    print(f"  Files scanned ({sum(file_counts.values())}): {fc_s}")
    print(f"  Clone families ({len(families)}, {sum(f.tokens for f in families)} redundant `{detector}` tokens):")
    for fam in families[:10]:
        print(f"    - {fam.id}: {fam.tokens} tok | {', '.join(map(safe_display_text, fam.members))}")
    if not families:
        print("    (none)")

    print("  SCC cycles:")
    any_cyc = False
    for pkg, c in sorted(cycles.items()):
        for comp in c.sccs:
            any_cyc = True
            print(f"    - {safe_display_text(pkg)}: {safe_display_text(format_scc(comp))}")
    if not any_cyc:
        print("    (none)")

    print(f"  Unresolved edges ({sum(unresolved_edges.values())} total):")
    for pkg, cnt in sorted(unresolved_edges.items()):
        print(f"    - {safe_display_text(pkg)}: {cnt}")
    if not unresolved_edges:
        print("    (none)")

    print("  Suppression hotspots:")
    for pkg, cnt in supp_hotspots[:10]:
        print(f"    - {safe_display_text(pkg)}: {cnt}")
    if not supp_hotspots:
        print("    (none)")

    print("  Largest source files:")
    for rel, ln in largest[:10]:
        print(f"    - {safe_display_text(rel)}: {ln} lines")
    if layers is not None and snap.layers is not None:
        _print_layer_report(layers, snap.layers.active_rules)
    return status


def _layer_report(
    measurement: LayerMeasurement, baseline: frozenset[LayerKey], waived: set[LayerKey],
) -> dict[str, Any]:
    stale: dict[str, list[tuple[str, ...]]] = defaultdict(list)
    for key in layer_stale_keys(measurement, baseline):
        stale[key.rule].append(key.as_tuple())
    integrity = (evaluate_layers(measurement, frozenset(), include_policy_state=False)
                 if measurement.input_errors else [])
    return {
        "status": measurement.status,
        **({"notices": list(measurement.notices)} if measurement.notices else {}),
        "omitted_rules": sorted(measurement.omitted_rules),
        "integrity": [finding.to_dict() for finding in integrity],
        "rules": [
            {
                "id": rule.id,
                "source_count": rule.source_count,
                "reference_count": rule.reference_count,
                "unresolved_reference_count": rule.unresolved_reference_count,
                "owners_seen": sorted(rule.owners_seen),
                "unmatched_selectors": sorted(rule.unmatched_selectors),
                "excluded_owners": sorted(rule.excluded_owners),
                "uncovered_files": sorted(rule.uncovered_files),
                "edges": [
                    {
                        "key": edge.key.as_tuple(),
                        "coverage": "baseline" if edge.key in baseline else "waiver" if edge.key in waived else "new",
                        "sites": [
                            {"file": site.file, "line": site.line, "offset": site.offset, "form": site.form,
                             "provenance": site.provenance}
                            for site in sorted(edge.sites, key=lambda site: site.site_key)
                        ],
                    }
                    for edge in sorted(rule.edges, key=lambda edge: edge.key)
                ],
                "stale_keys": stale[rule.id],
            }
            for rule in sorted(measurement.rule_reports, key=lambda rule: rule.id)
        ],
    }


def _print_layer_report(layers: dict[str, Any], rules: Sequence[LayerRule]) -> None:
    print(f"  Directed layer boundaries ({layers['status']}):")
    if layers["omitted_rules"]:
        print(f"    Omitted rules: {', '.join(layers['omitted_rules'])}")
    for notice in layers.get("notices", ()):
        print(f"    {safe_display_text(notice)}")
    for finding in layers["integrity"]:
        print(f"    Incomplete input at {safe_display_text(finding['file'])}:{finding['line']}: "
              f"{safe_display_text(finding['detail'])}")
    specs = {rule.id: rule for rule in rules}
    for rule in layers["rules"]:
        spec = specs[rule["id"]]
        print(f"    - {spec.id}: {rule['source_count']} sources, {rule['reference_count']} references "
              f"({rule['unresolved_reference_count']} unresolved)")
        unmatched = set(rule["unmatched_selectors"])
        for field, selectors in (("from", spec.from_globs), ("to", spec.to_globs), ("except_from", spec.except_from)):
            for selector in selectors:
                match = "matched files" if selector not in unmatched else "matched no files"
                print(f"      {field} selector {safe_display_text(selector)} {match}")
        if spec.to_external:
            print(f"      External names: {', '.join(spec.to_external)}")
        owners = ", ".join(f"{kind} {safe_display_text(owner)}" for kind, owner in rule["owners_seen"])
        print(f"      Resolver encountered: {owners or '(none)'}")
        for field, label in (("excluded_owners", "Excluded owner outside to"), ("uncovered_files", "Uncovered file")):
            for path in rule[field]:
                print(f"      {label}: {safe_display_text(path)}")
        for edge in rule["edges"]:
            print(f"      {edge['coverage']} {json.dumps(edge['key'], separators=(',', ':'))}")
            for site in edge["sites"]:
                print(f"        {safe_display_text(site['file'])}:{site['line']} at offset {site['offset']} "
                      f"({site['form']}, {safe_display_text(site['provenance'])})")
        for key in rule["stale_keys"]:
            print(f"      stale {json.dumps(key, separators=(',', ':'))}")
