"""Deterministic SARIF 2.1.0 emitter with stable `goodfence/v1` fingerprints and emitter-side merge."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
import hashlib
import json
import os
from typing import Any
from urllib.parse import quote_from_bytes

from goodfence import __version__
from goodfence.model import Finding

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"
FINGERPRINT_KEY = "goodfence/v1"
_FINGERPRINT_PREFIX = "goodfence-fp/1"


def effective_anchor(finding: Finding) -> str:
    """Returns producer-supplied `finding.anchor`, or fallback `file\\0symbol\\0expected`."""
    if finding.anchor:
        return finding.anchor
    return f"{finding.file}\x00{finding.symbol}\x00{finding.expected}"


def compute_fingerprint(rule: str, anchor: str) -> str:
    """Computes `sha256('goodfence-fp/1\\0' + rule + '\\0' + anchor)`."""
    payload = f"{_FINGERPRINT_PREFIX}\x00{rule}\x00{anchor}".encode("utf-8", errors="surrogateescape")
    return hashlib.sha256(payload).hexdigest()


def _to_relative_posix(path_str: str) -> str:
    norm = path_str.replace("\\", "/") if os.name == "nt" else path_str
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    return norm or "."


def _encode_artifact_uri(path_str: str) -> str:
    return quote_from_bytes(os.fsencode(path_str), safe=b"/")


def safe_display_text(text: str) -> str:
    """Renders surrogateescape POSIX paths safely for UTF-8 text/JSON output."""
    return text.encode("utf-8", errors="surrogateescape").decode("utf-8", errors="backslashreplace")


def _format_finding_message(f: Finding) -> str:
    base = f"{safe_display_text(f.symbol)}: expected {safe_display_text(f.expected)}, actual {safe_display_text(f.actual)}"
    return f"{base} ({safe_display_text(f.detail)})" if f.detail else base


def _level_of(severity: str) -> str:
    return "error" if severity == "HARD FAIL" else "warning"


def build_sarif_log(
    findings: Sequence[Finding] = (),
    *,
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
                                    "message": {"text": fatal_error},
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

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "goodfence",
                        "version": tool_version,
                        "rules": [{"id": rid} for rid in sorted(rule_ids)],
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "results": results,
            }
        ],
    }


def format_sarif(
    findings: Sequence[Finding] = (),
    *,
    fatal_error: str | None = None,
    tool_version: str = __version__,
) -> str:
    """Serializes a deterministic SARIF 2.1.0 JSON string with trailing newline."""
    return json.dumps(build_sarif_log(findings, fatal_error=fatal_error, tool_version=tool_version), indent=2) + "\n"
