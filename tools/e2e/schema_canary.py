#!/usr/bin/env python3
"""Tier C standalone host schema-drift canary for Goodfence v0.17.0.

Reads `scripts/hosts.toml` and validates:
  - `--offline-check`: closed registry enums, Stop-Line R2 invariants, timeout
    units, and locally installed host CLI `--version` strings (zero network).
  - `--live`: opt-in network fetch of upstream npm package metadata/version
    hashes for registered hosts. Never invoked from hermetic pytest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from typing import Any
import urllib.error
import urllib.request

DEFAULT_HOSTS_TOML = Path(__file__).resolve().parents[2] / "scripts" / "hosts.toml"

ENFORCEMENT_CLASSES = frozenset({"gate", "nudge", "advisory", "passthrough"})
WIRE_PROTOCOLS = frozenset({
    "stop_exit2", "agy_continue", "after_agent_deny",
    "cursor_followup", "agent_stop_block", "cascade_post",
    "delegate", "none",
})
CONFIG_SHAPES = frozenset({
    "nested_hooks_stop", "named_flat_stop", "nested_hooks_after_agent",
    "versioned_flat_stop", "versioned_agent_stop", "cascade_post_response", "none",
})
TIMEOUT_UNITS = frozenset({"s", "ms", "none"})
ALLOWED_AUTO_SPLICE = frozenset({"claude-code", "codex", "antigravity"})

# Major versions verified for hosts with automated setup or upstream npm canaries.
PINNED_VERSIONS = {"claude-code": "2.", "codex": "0.", "antigravity": "1.", "gemini-cli": "0."}

LOCAL_CLI_BINS: dict[str, tuple[str, ...]] = {
    "claude-code": ("claude", "--version"),
    "codex": ("codex", "--version"),
    "antigravity": ("agy", "--version"),
    "gemini-cli": ("gemini", "--version"),
    "cursor": ("cursor", "--version"),
    "vscode-copilot": ("code", "--version"),
    "opencode": ("opencode", "--version"),
    "zed": ("zed", "--version"),
    "aider": ("aider", "--version"),
}

UPSTREAM_NPM_META: dict[str, str] = {
    "claude-code": "https://registry.npmjs.org/@anthropic-ai/claude-code/latest",
    "codex": "https://registry.npmjs.org/@openai/codex/latest",
    "gemini-cli": "https://registry.npmjs.org/@google/gemini-cli/latest",
}


def load_registry(path: Path) -> dict[str, Any]:
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    if data.get("schema") != 1:
        raise ValueError(f"unsupported hosts.toml schema: {data.get('schema')!r}")
    return data


def validate_registry(data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    hosts = data.get("host")
    if not isinstance(hosts, list) or not hosts:
        return ["missing or empty [[host]] table"]

    stop_timeout = data.get("default_stop_timeout_s")
    margin = data.get("host_kill_tree_margin_s")
    if type(stop_timeout) is not int or type(margin) is not int or stop_timeout <= 0 or margin <= 0:
        errors.append("default_stop_timeout_s and host_kill_tree_margin_s must be positive integers")
        min_timeout_s = 30
    else:
        min_timeout_s = stop_timeout + margin

    seen_ids: set[str] = set()
    for entry in hosts:
        if not isinstance(entry, dict):
            errors.append("host entry is not a table")
            continue
        hid = entry.get("id")
        if not isinstance(hid, str) or not hid:
            errors.append("host entry missing string id")
            continue
        if hid in seen_ids:
            errors.append(f"duplicate host id: {hid}")
        seen_ids.add(hid)

        if entry.get("enforcement_class") not in ENFORCEMENT_CLASSES:
            errors.append(f"{hid}: invalid enforcement_class {entry.get('enforcement_class')!r}")
        if entry.get("wire_protocol") not in WIRE_PROTOCOLS:
            errors.append(f"{hid}: invalid wire_protocol {entry.get('wire_protocol')!r}")
        if entry.get("config_shape") not in CONFIG_SHAPES:
            errors.append(f"{hid}: invalid config_shape {entry.get('config_shape')!r}")
        tunit = entry.get("timeout_unit")
        tval = entry.get("timeout_value")
        if tunit not in TIMEOUT_UNITS:
            errors.append(f"{hid}: invalid timeout_unit {tunit!r}")
        elif type(tval) is not int or tval < 0:
            errors.append(f"{hid}: timeout_value must be non-negative int, got {tval!r}")
        elif tunit == "s" and tval < min_timeout_s:
            errors.append(f"{hid}: timeout {tval}s < minimum {min_timeout_s}s")
        elif tunit == "ms" and tval < min_timeout_s * 1000:
            errors.append(f"{hid}: timeout {tval}ms < minimum {min_timeout_s * 1000}ms")
        elif tunit == "none" and tval != 0:
            errors.append(f"{hid}: timeout_unit='none' requires timeout_value=0, got {tval}")

        if entry.get("auto_splice_user") is True:
            if entry.get("tier") != 1 or entry.get("verified") is not True or hid not in ALLOWED_AUTO_SPLICE:
                errors.append(f"{hid}: Stop-Line R2 violation (auto_splice_user=true outside verified Tier 1 set)")
        if hid == "gemini-cli" and (tunit != "ms" or tval != 30000):
            errors.append(f"gemini-cli: expected timeout 30000 ms, got {tval} {tunit}")
        if hid == "t3code" and (entry.get("enforcement_class") != "passthrough" or entry.get("auto_splice_user") is True):
            errors.append("t3code: must stay read-only passthrough")
    return errors


def probe_local_versions(host_ids: set[str]) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for hid, argv in sorted(LOCAL_CLI_BINS.items()):
        if hid not in host_ids:
            continue
        binary = shutil.which(argv[0])
        if not binary:
            results[hid] = {"present": False, "binary": argv[0], "version": None}
            continue
        try:
            proc = subprocess.run([binary, *argv[1:]], capture_output=True, text=True, timeout=5, check=False)
            raw = (proc.stdout or proc.stderr).strip().splitlines()
            version = raw[0][:120] if raw else ""
            results[hid] = {"present": True, "binary": argv[0], "returncode": proc.returncode, "version": version}
        except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
            results[hid] = {"present": True, "binary": argv[0], "error": str(exc)[:120]}
    return results


def validate_versions(versions: dict[str, dict[str, Any]]) -> list[str]:
    errors = []
    for hid, expected in PINNED_VERSIONS.items():
        info = versions.get(hid)
        if not info or not info["present"]:
            continue
        # CLIs may print a product label before or after the version.
        raw = info.get("version", "")
        match = re.search(r"\bv?([0-9]+\.[0-9]+(?:\.[0-9]+)*)\b", raw)
        if info.get("returncode") != 0 or not match:
            errors.append(f"{hid}: version probe failed: {info.get('error') or raw or 'empty output'}")
        elif not match[1].startswith(expected):
            errors.append(f"{hid}: version drift: expected {expected}x, detected {match[1]}")
    return errors


def fetch_live_metadata(host_ids: set[str], timeout_s: float = 10.0) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for hid, url in sorted(UPSTREAM_NPM_META.items()):
        if hid not in host_ids:
            continue
        req = urllib.request.Request(url, headers={"accept": "application/json", "user-agent": "goodfence-schema-canary"})
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                body = resp.read()
            parsed = json.loads(body.decode("utf-8"))
            results[hid] = {
                "ok": True,
                "url": url,
                "version": parsed.get("version"),
                "dist_integrity": (parsed.get("dist") or {}).get("integrity"),
                "meta_sha256": hashlib.sha256(body).hexdigest(),
            }
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            results[hid] = {"ok": False, "url": url, "error": str(exc)[:160]}
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Goodfence Tier C host registry schema-drift canary")
    parser.add_argument("--hosts-toml", type=Path, default=DEFAULT_HOSTS_TOML)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--offline-check", action="store_true", help="Validate hosts.toml and local CLI versions (no network)")
    mode.add_argument("--live", action="store_true", help="Opt-in network check of upstream npm metadata hashes")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    try:
        data = load_registry(args.hosts_toml)
    except (OSError, ValueError) as exc:
        print(f"error: failed to load {args.hosts_toml}: {exc}", file=sys.stderr)
        return 2

    errors = validate_registry(data)
    host_ids = {h["id"] for h in data.get("host", []) if isinstance(h, dict) and isinstance(h.get("id"), str)}
    versions = probe_local_versions(host_ids)
    version_errors = validate_versions(versions)
    report: dict[str, Any] = {
        "schema": 1,
        "hosts_toml": str(args.hosts_toml),
        "host_count": len(host_ids),
        "registry_errors": errors,
        "local_versions": versions,
        "version_errors": version_errors,
    }
    if args.live:
        upstream = fetch_live_metadata(host_ids)
        report["upstream_metadata"] = upstream
        live_ok = all(v.get("ok") for v in upstream.values())
        for hid, expected in PINNED_VERSIONS.items():
            info = upstream.get(hid)
            if info and info.get("ok") and isinstance(info.get("version"), str):
                if not info["version"].startswith(expected):
                    version_errors.append(
                        f"{hid}: upstream version drift: expected {expected}x, detected {info['version']}"
                    )
    else:
        live_ok = True

    ok = not errors and not version_errors and live_ok
    report["ok"] = ok
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "OK" if ok else "FAIL"
        print(f"schema_canary ({'live' if args.live else 'offline'}): {status} ({len(host_ids)} hosts)")
        for err in errors + version_errors:
            print(f"  ERROR: {err}")
        for hid, info in report["local_versions"].items():
            ver = info.get("version") if info.get("present") else "not installed"
            print(f"  local {hid}: {ver}")
        if args.live:
            for hid, info in report["upstream_metadata"].items():
                if info.get("ok"):
                    print(f"  upstream {hid}: {info.get('version')} sha256={info.get('meta_sha256', '')[:16]}")
                else:
                    print(f"  upstream {hid}: ERROR {info.get('error')}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
