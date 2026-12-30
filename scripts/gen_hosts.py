"""Generate `src/goodfence/agent/hosts.py` and `rust/src/hosts.rs` from `scripts/hosts.toml`."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SPEC_PATH = ROOT / "scripts/hosts.toml"
PY_OUT = ROOT / "src/goodfence/agent/hosts.py"
RS_OUT = ROOT / "rust/src/hosts.rs"

CLASSES = {"gate", "nudge", "advisory", "passthrough"}
PROTOCOLS = {
    "stop_exit2", "agy_continue", "after_agent_deny",
    "cursor_followup", "agent_stop_block", "cascade_post",
    "delegate", "none",
}
SHAPES = {
    "nested_hooks_stop", "named_flat_stop", "nested_hooks_after_agent",
    "versioned_flat_stop", "versioned_agent_stop", "cascade_post_response", "none",
}
UNITS = {"s", "ms", "none"}
REQUIRED = {
    "id", "tier", "enforcement_class", "wire_protocol", "config_shape",
    "auto_splice_user", "verified", "env_home_var", "detect_dir", "config_rel",
    "event_name", "timeout_value", "timeout_unit", "supports_command_windows",
    "skill_client", "skill_rel", "legacy_skill_rels", "snippet_rel", "project_rules_rel",
}


def load_spec() -> tuple[dict, str]:
    raw = SPEC_PATH.read_bytes()
    data = tomllib.loads(raw.decode("utf-8"))
    if data.get("schema") != 1:
        raise ValueError("hosts.toml schema must be 1")
    seen: set[str] = set()
    for row in data["host"]:
        if set(row) != REQUIRED:
            raise ValueError(f"host {row.get('id')}: field mismatch {set(row) ^ REQUIRED}")
        hid = row["id"]
        if hid in seen or not hid:
            raise ValueError(f"duplicate or empty host id {hid!r}")
        seen.add(hid)
        if row["enforcement_class"] not in CLASSES:
            raise ValueError(f"bad class for {hid}")
        if row["wire_protocol"] not in PROTOCOLS:
            raise ValueError(f"bad protocol for {hid}")
        if row["config_shape"] not in SHAPES:
            raise ValueError(f"bad shape for {hid}")
        if row["timeout_unit"] not in UNITS:
            raise ValueError(f"bad timeout_unit for {hid}")
        if row["auto_splice_user"] and not row["verified"]:
            raise ValueError(f"R2 violation: {hid} cannot auto_splice_user without verified=true")
        for key in ("detect_dir", "config_rel", "skill_rel", "snippet_rel", "project_rules_rel"):
            val = row[key]
            if val.startswith("/") or ".." in val.split("/"):
                raise ValueError(f"unsafe relative path in {hid}.{key}: {val!r}")
        for rel in row["legacy_skill_rels"]:
            if rel.startswith("/") or ".." in rel.split("/"):
                raise ValueError(f"unsafe legacy path in {hid}: {rel!r}")
    digest = sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return data, digest


def render_python(data: dict, digest: str) -> str:
    lines = [
        '"""Generated host adapter registry (do not edit; run `python3 -I -B scripts/gen_hosts.py`)."""',
        "",
        "from __future__ import annotations",
        "",
        "from dataclasses import dataclass",
        "import os",
        "from pathlib import Path",
        "",
        f"REGISTRY_SCHEMA = {data['schema']}",
        f'REGISTRY_SHA256 = "{digest}"',
        f"DEFAULT_STOP_TIMEOUT_S = {data['default_stop_timeout_s']}",
        f"HOST_KILL_TREE_MARGIN_S = {data['host_kill_tree_margin_s']}",
        "MIN_HOST_STOP_TIMEOUT_S = DEFAULT_STOP_TIMEOUT_S + HOST_KILL_TREE_MARGIN_S",
        "",
        "",
        "@dataclass(frozen=True, slots=True)",
        "class HostSpec:",
        "    id: str",
        "    tier: int",
        "    enforcement_class: str",
        "    wire_protocol: str",
        "    config_shape: str",
        "    auto_splice_user: bool",
        "    verified: bool",
        "    env_home_var: str",
        "    detect_dir: str",
        "    config_rel: str",
        "    event_name: str",
        "    timeout_value: int",
        "    timeout_unit: str",
        "    supports_command_windows: bool",
        "    skill_client: str",
        "    skill_rel: str",
        "    legacy_skill_rels: tuple[str, ...]",
        "    snippet_rel: str",
        "    project_rules_rel: str",
        "",
        "",
        "HOSTS: tuple[HostSpec, ...] = (",
    ]
    for r in data["host"]:
        legacy = ", ".join(repr(x) for x in r["legacy_skill_rels"])
        if len(r["legacy_skill_rels"]) == 1:
            legacy += ","
        lines.append(
            f"    HostSpec({r['id']!r}, {r['tier']}, {r['enforcement_class']!r}, {r['wire_protocol']!r}, "
            f"{r['config_shape']!r}, {r['auto_splice_user']!r}, {r['verified']!r}, {r['env_home_var']!r}, "
            f"{r['detect_dir']!r}, {r['config_rel']!r}, {r['event_name']!r}, {r['timeout_value']}, "
            f"{r['timeout_unit']!r}, {r['supports_command_windows']!r}, {r['skill_client']!r}, "
            f"{r['skill_rel']!r}, ({legacy}), {r['snippet_rel']!r}, {r['project_rules_rel']!r}),"
        )
    lines.extend([
        ")",
        "",
        "HOST_BY_ID: dict[str, HostSpec] = {h.id: h for h in HOSTS}",
        'CONFIG_HOST_IDS: tuple[str, ...] = tuple(h.id for h in HOSTS if h.config_shape != "none")',
        'TRANSPORT_HOST_IDS: tuple[str, ...] = tuple(h.id for h in HOSTS if h.wire_protocol not in ("none", "delegate"))',
        "AUTO_SPLICE_HOST_IDS: tuple[str, ...] = tuple(h.id for h in HOSTS if h.auto_splice_user)",
        "TIER1_HOST_IDS: tuple[str, ...] = tuple(h.id for h in HOSTS if h.tier == 1)",
        "",
        "",
        "def get_host(host_id: str) -> HostSpec | None:",
        "    return HOST_BY_ID.get(host_id)",
        "",
        "",
        "def resolve_host_root(home: Path, spec: HostSpec, env: dict[str, str] | None = None) -> Path | None:",
        '    """Resolve a host root directory, honoring validated absolute env overrides when present."""',
        "    if not spec.detect_dir:",
        "        return None",
        "    source = os.environ if env is None else env",
        "    if spec.env_home_var:",
        '        raw = source.get(spec.env_home_var, "").strip()',
        "        if raw and os.path.isabs(raw):",
        "            return Path(raw)",
        "    return home.joinpath(*spec.detect_dir.split('/'))",
        "",
        "",
        "def resolve_config_path(home: Path, spec: HostSpec, env: dict[str, str] | None = None) -> Path | None:",
        '    """Resolve the user-scope hook config file path for `spec`, honoring env overrides."""',
        "    if not spec.config_rel:",
        "        return None",
        "    root = resolve_host_root(home, spec, env=env)",
        "    if root is None:",
        "        return home.joinpath(*spec.config_rel.split('/'))",
        "    prefix = spec.detect_dir + '/'",
        "    if spec.env_home_var and spec.config_rel.startswith(prefix):",
        "        rel = spec.config_rel[len(prefix):]",
        "        return root.joinpath(*rel.split('/'))",
        "    return home.joinpath(*spec.config_rel.split('/'))",
        "",
    ])
    return "\n".join(lines)


def _rs_enum(prefix: str, snake: str) -> str:
    camel = "".join(part.capitalize() for part in snake.split("_"))
    return f"{prefix}::{camel}"


def _rs_str(val: str) -> str:
    return json.dumps(val)


def render_rust(data: dict, digest: str) -> str:
    lines = [
        "#![forbid(unsafe_code)]",
        "//! Generated host adapter registry (do not edit; run `python3 -I -B scripts/gen_hosts.py`).",
        "",
        f"pub const REGISTRY_SCHEMA: u32 = {data['schema']};",
        f'pub const REGISTRY_SHA256: &str = "{digest}";',
        f"pub const DEFAULT_STOP_TIMEOUT_S: u64 = {data['default_stop_timeout_s']};",
        f"pub const HOST_KILL_TREE_MARGIN_S: u64 = {data['host_kill_tree_margin_s']};",
        "pub const MIN_HOST_STOP_TIMEOUT_S: u64 = DEFAULT_STOP_TIMEOUT_S + HOST_KILL_TREE_MARGIN_S;",
        "",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        "pub enum EnforcementClass { Gate, Nudge, Advisory, Passthrough }",
        "",
        "impl EnforcementClass {",
        "    pub const fn as_str(self) -> &'static str {",
        '        match self { Self::Gate => "gate", Self::Nudge => "nudge", Self::Advisory => "advisory", Self::Passthrough => "passthrough" }',
        "    }",
        "}",
        "",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        "pub enum WireProtocol {",
        "    StopExit2, AgyContinue, AfterAgentDeny, CursorFollowup, AgentStopBlock, CascadePost, Delegate, None,",
        "}",
        "",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        "pub enum ConfigShape {",
        "    NestedHooksStop, NamedFlatStop, NestedHooksAfterAgent, VersionedFlatStop, VersionedAgentStop, CascadePostResponse, None,",
        "}",
        "",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        "pub enum TimeoutUnit { S, Ms, None }",
        "",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        "pub struct HostSpec {",
        "    pub id: &'static str,",
        "    pub tier: u8,",
        "    pub enforcement_class: EnforcementClass,",
        "    pub wire_protocol: WireProtocol,",
        "    pub config_shape: ConfigShape,",
        "    pub auto_splice_user: bool,",
        "    pub verified: bool,",
        "    pub env_home_var: &'static str,",
        "    pub detect_dir: &'static str,",
        "    pub config_rel: &'static str,",
        "    pub event_name: &'static str,",
        "    pub timeout_value: u64,",
        "    pub timeout_unit: TimeoutUnit,",
        "    pub supports_command_windows: bool,",
        "    pub skill_client: &'static str,",
        "    pub skill_rel: &'static str,",
        "    pub legacy_skill_rels: &'static [&'static str],",
        "    pub snippet_rel: &'static str,",
        "    pub project_rules_rel: &'static str,",
        "}",
        "",
        "pub const HOSTS: &[HostSpec] = &[",
    ]
    for r in data["host"]:
        legacy = ", ".join(_rs_str(x) for x in r["legacy_skill_rels"])
        lines.extend([
            "    HostSpec {",
            f"        id: {_rs_str(r['id'])}, tier: {r['tier']},",
            f"        enforcement_class: {_rs_enum('EnforcementClass', r['enforcement_class'])},",
            f"        wire_protocol: {_rs_enum('WireProtocol', r['wire_protocol'])},",
            f"        config_shape: {_rs_enum('ConfigShape', r['config_shape'])},",
            f"        auto_splice_user: {str(r['auto_splice_user']).lower()}, verified: {str(r['verified']).lower()},",
            f"        env_home_var: {_rs_str(r['env_home_var'])}, detect_dir: {_rs_str(r['detect_dir'])},",
            f"        config_rel: {_rs_str(r['config_rel'])}, event_name: {_rs_str(r['event_name'])},",
            f"        timeout_value: {r['timeout_value']}, timeout_unit: {_rs_enum('TimeoutUnit', r['timeout_unit'])},",
            f"        supports_command_windows: {str(r['supports_command_windows']).lower()},",
            f"        skill_client: {_rs_str(r['skill_client'])}, skill_rel: {_rs_str(r['skill_rel'])},",
            f"        legacy_skill_rels: &[{legacy}], snippet_rel: {_rs_str(r['snippet_rel'])},",
            f"        project_rules_rel: {_rs_str(r['project_rules_rel'])},",
            "    },",
        ])
    lines.extend([
        "];",
        "",
        "pub fn get_host(id: &str) -> Option<&'static HostSpec> {",
        "    HOSTS.iter().find(|h| h.id == id)",
        "}",
        "",
        "pub fn supports_config(spec: &HostSpec) -> bool {",
        "    spec.config_shape != ConfigShape::None",
        "}",
        "",
        "pub fn supports_transport(spec: &HostSpec) -> bool {",
        "    !matches!(spec.wire_protocol, WireProtocol::None | WireProtocol::Delegate)",
        "}",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify checked-in files match hosts.toml")
    args = parser.parse_args()
    data, digest = load_spec()
    py_text = render_python(data, digest)
    rs_text = render_rust(data, digest)
    if args.check:
        if PY_OUT.read_text("utf-8") != py_text:
            sys.stderr.write("gen_hosts: src/goodfence/agent/hosts.py is out of sync with scripts/hosts.toml\n")
            return 1
        if RS_OUT.read_text("utf-8") != rs_text:
            sys.stderr.write("gen_hosts: rust/src/hosts.rs is out of sync with scripts/hosts.toml\n")
            return 1
        print(f"hosts registry OK: {len(data['host'])} hosts, sha256={digest[:16]}")
        return 0
    PY_OUT.write_text(py_text, encoding="utf-8")
    RS_OUT.write_text(rs_text, encoding="utf-8")
    print(f"generated hosts.py and hosts.rs ({len(data['host'])} hosts, sha256={digest[:16]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
