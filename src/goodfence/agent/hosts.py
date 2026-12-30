"""Generated host adapter registry (do not edit; run `python3 -I -B scripts/gen_hosts.py`)."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

REGISTRY_SCHEMA = 1
REGISTRY_SHA256 = "99ccc60eaf063fb058baf7fa74e1a4c0458a5902439d5b4356f222e958eaa7c7"
DEFAULT_STOP_TIMEOUT_S = 20
HOST_KILL_TREE_MARGIN_S = 10
MIN_HOST_STOP_TIMEOUT_S = DEFAULT_STOP_TIMEOUT_S + HOST_KILL_TREE_MARGIN_S


@dataclass(frozen=True, slots=True)
class HostSpec:
    id: str
    tier: int
    enforcement_class: str
    wire_protocol: str
    config_shape: str
    auto_splice_user: bool
    verified: bool
    env_home_var: str
    detect_dir: str
    config_rel: str
    event_name: str
    timeout_value: int
    timeout_unit: str
    supports_command_windows: bool
    skill_client: str
    skill_rel: str
    legacy_skill_rels: tuple[str, ...]
    snippet_rel: str
    project_rules_rel: str


HOSTS: tuple[HostSpec, ...] = (
    HostSpec('claude-code', 1, 'gate', 'stop_exit2', 'nested_hooks_stop', True, True, 'CLAUDE_CONFIG_DIR', '.claude', '.claude/settings.json', 'Stop', 30, 's', False, 'claude', '.claude/skills/goodfence', (), '.claude/CLAUDE.md', ''),
    HostSpec('codex', 1, 'gate', 'stop_exit2', 'nested_hooks_stop', True, True, 'CODEX_HOME', '.codex', '.codex/hooks.json', 'Stop', 30, 's', True, 'codex', '.agents/skills/goodfence', ('.codex/skills/goodfence',), '.codex/AGENTS.md', ''),
    HostSpec('antigravity', 1, 'nudge', 'agy_continue', 'named_flat_stop', True, True, '', '.gemini/config', '.gemini/config/hooks.json', 'Stop', 30, 's', False, 'antigravity', '.gemini/config/skills/goodfence', ('.gemini/antigravity/skills/goodfence',), '', ''),
    HostSpec('gemini-cli', 2, 'gate', 'after_agent_deny', 'nested_hooks_after_agent', False, False, '', '.gemini', '.gemini/settings.json', 'AfterAgent', 30000, 'ms', False, 'gemini', '.gemini/skills/goodfence', (), '.gemini/GEMINI.md', ''),
    HostSpec('cursor', 2, 'nudge', 'cursor_followup', 'versioned_flat_stop', False, False, '', '.cursor', '.cursor/hooks.json', 'stop', 30, 's', False, '', '', (), '', '.cursor/rules/goodfence.mdc'),
    HostSpec('vscode-copilot', 2, 'gate', 'agent_stop_block', 'versioned_agent_stop', False, False, '', '.copilot', '.copilot/hooks/goodfence.json', 'agentStop', 30, 's', False, '', '', (), '', '.github/copilot-instructions.md'),
    HostSpec('windsurf', 2, 'advisory', 'cascade_post', 'cascade_post_response', False, False, '', '.codeium/windsurf', '.codeium/windsurf/hooks.json', 'post_cascade_response', 0, 'none', False, '', '', (), '', '.windsurf/rules/goodfence.md'),
    HostSpec('t3code', 2, 'passthrough', 'delegate', 'none', False, False, 'T3CODE_HOME', '.t3', '.t3/userdata/settings.json', '', 0, 'none', False, '', '', (), '', ''),
    HostSpec('cline', 2, 'advisory', 'none', 'none', False, False, '', '', '', '', 0, 'none', False, '', '', (), '', '.clinerules/goodfence.md'),
    HostSpec('roo', 2, 'advisory', 'none', 'none', False, False, '', '', '', '', 0, 'none', False, '', '', (), '', '.roo/rules/goodfence.md'),
    HostSpec('opencode', 2, 'advisory', 'none', 'none', False, False, '', '.config/opencode', '.config/opencode/opencode.json', '', 0, 'none', False, 'opencode', '.config/opencode/skills/goodfence', (), '', ''),
    HostSpec('zed', 2, 'advisory', 'none', 'none', False, False, '', '.config/zed', '', '', 0, 'none', False, '', '', (), '', '.rules'),
    HostSpec('aider', 2, 'advisory', 'none', 'none', False, False, '', '', '', '', 0, 'none', False, '', '', (), '', 'CONVENTIONS.md'),
)

HOST_BY_ID: dict[str, HostSpec] = {h.id: h for h in HOSTS}
CONFIG_HOST_IDS: tuple[str, ...] = tuple(h.id for h in HOSTS if h.config_shape != "none")
TRANSPORT_HOST_IDS: tuple[str, ...] = tuple(h.id for h in HOSTS if h.wire_protocol not in ("none", "delegate"))
AUTO_SPLICE_HOST_IDS: tuple[str, ...] = tuple(h.id for h in HOSTS if h.auto_splice_user)
TIER1_HOST_IDS: tuple[str, ...] = tuple(h.id for h in HOSTS if h.tier == 1)


def get_host(host_id: str) -> HostSpec | None:
    return HOST_BY_ID.get(host_id)


def resolve_host_root(home: Path, spec: HostSpec, env: dict[str, str] | None = None) -> Path | None:
    """Resolve a host root directory, honoring validated absolute env overrides when present."""
    if not spec.detect_dir:
        return None
    source = os.environ if env is None else env
    if spec.env_home_var:
        raw = source.get(spec.env_home_var, "").strip()
        if raw and os.path.isabs(raw):
            return Path(raw)
    return home.joinpath(*spec.detect_dir.split('/'))


def resolve_config_path(home: Path, spec: HostSpec, env: dict[str, str] | None = None) -> Path | None:
    """Resolve the user-scope hook config file path for `spec`, honoring env overrides."""
    if not spec.config_rel:
        return None
    root = resolve_host_root(home, spec, env=env)
    if root is None:
        return home.joinpath(*spec.config_rel.split('/'))
    prefix = spec.detect_dir + '/'
    if spec.env_home_var and spec.config_rel.startswith(prefix):
        rel = spec.config_rel[len(prefix):]
        return root.joinpath(*rel.split('/'))
    return home.joinpath(*spec.config_rel.split('/'))
