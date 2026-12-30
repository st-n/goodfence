#![forbid(unsafe_code)]

//! Fail-closed Stop gate, atomic private session counters, 4-file Team Policy Authority, and host adapter (Wave 2 Lane T).

pub mod adapter;
pub(crate) mod authority;
pub(crate) mod conversation;
pub(crate) mod display;
mod dying;
mod entries;
mod folders;
mod gate;
mod outcome;
mod record;
pub(crate) mod release;
pub(crate) mod state;

pub use adapter::{ANTIGRAVITY_ALLOW, AntigravityStop, Work, DEFAULT_STOP_TIMEOUT_S, HOST_KILL_TREE_MARGIN_S, MIN_HOST_STOP_TIMEOUT_S, stop_config, stop_transport};
pub use authority::{AuthorityMode, AuthoritySnapshot, MARKER_REL, POLICY_FILES};
pub use crate::authority::non_waivable as is_non_waivable_rule;
pub use display::safe_display_text;
pub use gate::{
    CheckerRunner, HookPayload, MAX_HOOK_PAYLOAD_BYTES, MAX_IDENTICAL_BLOCKS_PER_SESSION,
    MAX_TOTAL_BLOCKS_PER_CYCLE, SelfExecChecker, StopArgs, parse_hook_payload,
    supervise_stop, supervise_stop_with_state_base,
};
pub use outcome::{Cause, StopOutcome, Verdict};
pub use state::{BlockCounts, MAX_REARMS_PER_REPO, SessionStore};

use crate::hosts::WireProtocol;
use crate::types::FenceResult;

/// Top-level native Stop entry point (`host == None` -> Gate; `host == Some` -> Host Transport `QA-M5-2`).
pub fn run_hook_stop(args: &StopArgs) -> FenceResult<i32> {
    run_hook_stop_from_cli(args, true, false)
}

/// For the command only, which owns its process.
pub(crate) fn install_last_word(args: &StopArgs) {
    let protocol = args.host.as_deref().and_then(|host| adapter::wire_protocol_for_host(host).ok());
    dying::install(protocol.unwrap_or(WireProtocol::None), args);
}

/// `root_explicit == false` lets JSON host transports take the workspace from their payload (`--root` absent).
pub(crate) fn run_hook_stop_from_cli(args: &StopArgs, root_explicit: bool, no_cache: bool) -> FenceResult<i32> {
    match args.host.as_deref() {
        Some(host) => adapter::run_host_transport(host, args, root_explicit, no_cache),
        None => Ok(adapter::deliver(gate::run_worker(args, no_cache), false)),
    }
}

#[cfg(test)]
#[path = "../../../tests/ng/T/mod.rs"]
mod ng_t_tests;
