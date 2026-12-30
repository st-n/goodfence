#![forbid(unsafe_code)]
//! Generated host adapter registry (do not edit; run `python3 -I -B scripts/gen_hosts.py`).

pub const REGISTRY_SCHEMA: u32 = 1;
pub const REGISTRY_SHA256: &str = "99ccc60eaf063fb058baf7fa74e1a4c0458a5902439d5b4356f222e958eaa7c7";
pub const DEFAULT_STOP_TIMEOUT_S: u64 = 20;
pub const HOST_KILL_TREE_MARGIN_S: u64 = 10;
pub const MIN_HOST_STOP_TIMEOUT_S: u64 = DEFAULT_STOP_TIMEOUT_S + HOST_KILL_TREE_MARGIN_S;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforcementClass { Gate, Nudge, Advisory, Passthrough }

impl EnforcementClass {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Gate => "gate", Self::Nudge => "nudge", Self::Advisory => "advisory", Self::Passthrough => "passthrough" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireProtocol {
    StopExit2, AgyContinue, AfterAgentDeny, CursorFollowup, AgentStopBlock, CascadePost, Delegate, None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigShape {
    NestedHooksStop, NamedFlatStop, NestedHooksAfterAgent, VersionedFlatStop, VersionedAgentStop, CascadePostResponse, None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutUnit { S, Ms, None }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostSpec {
    pub id: &'static str,
    pub tier: u8,
    pub enforcement_class: EnforcementClass,
    pub wire_protocol: WireProtocol,
    pub config_shape: ConfigShape,
    pub auto_splice_user: bool,
    pub verified: bool,
    pub env_home_var: &'static str,
    pub detect_dir: &'static str,
    pub config_rel: &'static str,
    pub event_name: &'static str,
    pub timeout_value: u64,
    pub timeout_unit: TimeoutUnit,
    pub supports_command_windows: bool,
    pub skill_client: &'static str,
    pub skill_rel: &'static str,
    pub legacy_skill_rels: &'static [&'static str],
    pub snippet_rel: &'static str,
    pub project_rules_rel: &'static str,
}

pub const HOSTS: &[HostSpec] = &[
    HostSpec {
        id: "claude-code", tier: 1,
        enforcement_class: EnforcementClass::Gate,
        wire_protocol: WireProtocol::StopExit2,
        config_shape: ConfigShape::NestedHooksStop,
        auto_splice_user: true, verified: true,
        env_home_var: "CLAUDE_CONFIG_DIR", detect_dir: ".claude",
        config_rel: ".claude/settings.json", event_name: "Stop",
        timeout_value: 30, timeout_unit: TimeoutUnit::S,
        supports_command_windows: false,
        skill_client: "claude", skill_rel: ".claude/skills/goodfence",
        legacy_skill_rels: &[], snippet_rel: ".claude/CLAUDE.md",
        project_rules_rel: "",
    },
    HostSpec {
        id: "codex", tier: 1,
        enforcement_class: EnforcementClass::Gate,
        wire_protocol: WireProtocol::StopExit2,
        config_shape: ConfigShape::NestedHooksStop,
        auto_splice_user: true, verified: true,
        env_home_var: "CODEX_HOME", detect_dir: ".codex",
        config_rel: ".codex/hooks.json", event_name: "Stop",
        timeout_value: 30, timeout_unit: TimeoutUnit::S,
        supports_command_windows: true,
        skill_client: "codex", skill_rel: ".agents/skills/goodfence",
        legacy_skill_rels: &[".codex/skills/goodfence"], snippet_rel: ".codex/AGENTS.md",
        project_rules_rel: "",
    },
    HostSpec {
        id: "antigravity", tier: 1,
        enforcement_class: EnforcementClass::Nudge,
        wire_protocol: WireProtocol::AgyContinue,
        config_shape: ConfigShape::NamedFlatStop,
        auto_splice_user: true, verified: true,
        env_home_var: "", detect_dir: ".gemini/config",
        config_rel: ".gemini/config/hooks.json", event_name: "Stop",
        timeout_value: 30, timeout_unit: TimeoutUnit::S,
        supports_command_windows: false,
        skill_client: "antigravity", skill_rel: ".gemini/config/skills/goodfence",
        legacy_skill_rels: &[".gemini/antigravity/skills/goodfence"], snippet_rel: "",
        project_rules_rel: "",
    },
    HostSpec {
        id: "gemini-cli", tier: 2,
        enforcement_class: EnforcementClass::Gate,
        wire_protocol: WireProtocol::AfterAgentDeny,
        config_shape: ConfigShape::NestedHooksAfterAgent,
        auto_splice_user: false, verified: false,
        env_home_var: "", detect_dir: ".gemini",
        config_rel: ".gemini/settings.json", event_name: "AfterAgent",
        timeout_value: 30000, timeout_unit: TimeoutUnit::Ms,
        supports_command_windows: false,
        skill_client: "gemini", skill_rel: ".gemini/skills/goodfence",
        legacy_skill_rels: &[], snippet_rel: ".gemini/GEMINI.md",
        project_rules_rel: "",
    },
    HostSpec {
        id: "cursor", tier: 2,
        enforcement_class: EnforcementClass::Nudge,
        wire_protocol: WireProtocol::CursorFollowup,
        config_shape: ConfigShape::VersionedFlatStop,
        auto_splice_user: false, verified: false,
        env_home_var: "", detect_dir: ".cursor",
        config_rel: ".cursor/hooks.json", event_name: "stop",
        timeout_value: 30, timeout_unit: TimeoutUnit::S,
        supports_command_windows: false,
        skill_client: "", skill_rel: "",
        legacy_skill_rels: &[], snippet_rel: "",
        project_rules_rel: ".cursor/rules/goodfence.mdc",
    },
    HostSpec {
        id: "vscode-copilot", tier: 2,
        enforcement_class: EnforcementClass::Gate,
        wire_protocol: WireProtocol::AgentStopBlock,
        config_shape: ConfigShape::VersionedAgentStop,
        auto_splice_user: false, verified: false,
        env_home_var: "", detect_dir: ".copilot",
        config_rel: ".copilot/hooks/goodfence.json", event_name: "agentStop",
        timeout_value: 30, timeout_unit: TimeoutUnit::S,
        supports_command_windows: false,
        skill_client: "", skill_rel: "",
        legacy_skill_rels: &[], snippet_rel: "",
        project_rules_rel: ".github/copilot-instructions.md",
    },
    HostSpec {
        id: "windsurf", tier: 2,
        enforcement_class: EnforcementClass::Advisory,
        wire_protocol: WireProtocol::CascadePost,
        config_shape: ConfigShape::CascadePostResponse,
        auto_splice_user: false, verified: false,
        env_home_var: "", detect_dir: ".codeium/windsurf",
        config_rel: ".codeium/windsurf/hooks.json", event_name: "post_cascade_response",
        timeout_value: 0, timeout_unit: TimeoutUnit::None,
        supports_command_windows: false,
        skill_client: "", skill_rel: "",
        legacy_skill_rels: &[], snippet_rel: "",
        project_rules_rel: ".windsurf/rules/goodfence.md",
    },
    HostSpec {
        id: "t3code", tier: 2,
        enforcement_class: EnforcementClass::Passthrough,
        wire_protocol: WireProtocol::Delegate,
        config_shape: ConfigShape::None,
        auto_splice_user: false, verified: false,
        env_home_var: "T3CODE_HOME", detect_dir: ".t3",
        config_rel: ".t3/userdata/settings.json", event_name: "",
        timeout_value: 0, timeout_unit: TimeoutUnit::None,
        supports_command_windows: false,
        skill_client: "", skill_rel: "",
        legacy_skill_rels: &[], snippet_rel: "",
        project_rules_rel: "",
    },
    HostSpec {
        id: "cline", tier: 2,
        enforcement_class: EnforcementClass::Advisory,
        wire_protocol: WireProtocol::None,
        config_shape: ConfigShape::None,
        auto_splice_user: false, verified: false,
        env_home_var: "", detect_dir: "",
        config_rel: "", event_name: "",
        timeout_value: 0, timeout_unit: TimeoutUnit::None,
        supports_command_windows: false,
        skill_client: "", skill_rel: "",
        legacy_skill_rels: &[], snippet_rel: "",
        project_rules_rel: ".clinerules/goodfence.md",
    },
    HostSpec {
        id: "roo", tier: 2,
        enforcement_class: EnforcementClass::Advisory,
        wire_protocol: WireProtocol::None,
        config_shape: ConfigShape::None,
        auto_splice_user: false, verified: false,
        env_home_var: "", detect_dir: "",
        config_rel: "", event_name: "",
        timeout_value: 0, timeout_unit: TimeoutUnit::None,
        supports_command_windows: false,
        skill_client: "", skill_rel: "",
        legacy_skill_rels: &[], snippet_rel: "",
        project_rules_rel: ".roo/rules/goodfence.md",
    },
    HostSpec {
        id: "opencode", tier: 2,
        enforcement_class: EnforcementClass::Advisory,
        wire_protocol: WireProtocol::None,
        config_shape: ConfigShape::None,
        auto_splice_user: false, verified: false,
        env_home_var: "", detect_dir: ".config/opencode",
        config_rel: ".config/opencode/opencode.json", event_name: "",
        timeout_value: 0, timeout_unit: TimeoutUnit::None,
        supports_command_windows: false,
        skill_client: "opencode", skill_rel: ".config/opencode/skills/goodfence",
        legacy_skill_rels: &[], snippet_rel: "",
        project_rules_rel: "",
    },
    HostSpec {
        id: "zed", tier: 2,
        enforcement_class: EnforcementClass::Advisory,
        wire_protocol: WireProtocol::None,
        config_shape: ConfigShape::None,
        auto_splice_user: false, verified: false,
        env_home_var: "", detect_dir: ".config/zed",
        config_rel: "", event_name: "",
        timeout_value: 0, timeout_unit: TimeoutUnit::None,
        supports_command_windows: false,
        skill_client: "", skill_rel: "",
        legacy_skill_rels: &[], snippet_rel: "",
        project_rules_rel: ".rules",
    },
    HostSpec {
        id: "aider", tier: 2,
        enforcement_class: EnforcementClass::Advisory,
        wire_protocol: WireProtocol::None,
        config_shape: ConfigShape::None,
        auto_splice_user: false, verified: false,
        env_home_var: "", detect_dir: "",
        config_rel: "", event_name: "",
        timeout_value: 0, timeout_unit: TimeoutUnit::None,
        supports_command_windows: false,
        skill_client: "", skill_rel: "",
        legacy_skill_rels: &[], snippet_rel: "",
        project_rules_rel: "CONVENTIONS.md",
    },
];

pub fn get_host(id: &str) -> Option<&'static HostSpec> {
    HOSTS.iter().find(|h| h.id == id)
}

pub fn supports_config(spec: &HostSpec) -> bool {
    spec.config_shape != ConfigShape::None
}

pub fn supports_transport(spec: &HostSpec) -> bool {
    !matches!(spec.wire_protocol, WireProtocol::None | WireProtocol::Delegate)
}
