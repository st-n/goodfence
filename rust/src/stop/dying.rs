#![forbid(unsafe_code)]
//! What a Stop hook still says to its host if the program dies or hangs. The answers are the regular ones for the causes
//! `engine` and `deadline`, prepared while the program is well. The state folder may hang, and then the answer that
//! was prepared before stays.

use super::record::{
    ALLOW_JSON, BLOCK_PREFIX, CONTINUE_PREFIX, FOLLOWUP_PREFIX, ON_STDERR, RECORD_SUFFIX, format_bounded_record,
    format_halt_json,
};
use super::conversation::{Conversation, Turn, told_text, workspace};
use super::gate::{self, HookPayload, StopArgs};
use super::record::stdout_is_read;
use super::outcome::Cause;
use crate::hosts::WireProtocol;
use crate::sys::last_word::{self, Answer, LastWord, Note};
use std::path::Path;
use std::time::{Duration, Instant};

/// A host that can only make the agent go on: the notice, or `{}` where the agent was told before.
fn nudge(ask: &str, turn: Turn, cause: Cause, log: Vec<u8>) -> Answer {
    let (note, record) = match turn {
        Turn::Tell(note) => (note.and_then(|note| Note::new(&note, told_text(cause))), format_bounded_record(ask, RECORD_SUFFIX, &cause.notice())),
        Turn::Quiet(gone) => (gone.and_then(|gone| Note::new(&gone, String::new())), ALLOW_JSON.to_owned()),
    };
    Answer { note, record: record.into(), log, code: 0 }
}

fn answer(protocol: WireProtocol, turn: &dyn Fn(Cause) -> Turn, cause: Cause) -> Answer {
    let log = format!("goodfence stop hook: {}", cause.sentence()).into_bytes();
    let plain = |record: String, code| Answer { note: None, record: record.into(), log: log.clone(), code };
    match protocol {
        WireProtocol::AgyContinue => nudge(CONTINUE_PREFIX, turn(cause), cause, log),
        WireProtocol::CursorFollowup => nudge(FOLLOWUP_PREFIX, turn(cause), cause, log),
        WireProtocol::AgentStopBlock => nudge(BLOCK_PREFIX, turn(cause), cause, log),
        WireProtocol::StopExit2 | WireProtocol::AfterAgentDeny => match format_halt_json(&cause.halt("no answer from the check")) {
            Ok(halt) => plain(halt, 0),
            Err(_) => plain(ON_STDERR.to_owned(), 2),
        },
        WireProtocol::CascadePost => plain(ALLOW_JSON.to_owned(), 0),
        WireProtocol::Delegate | WireProtocol::None => plain(ON_STDERR.to_owned(), 2),
    }
}

fn words(protocol: WireProtocol, turn: &dyn Fn(Cause) -> Turn) -> LastWord {
    let of = |cause: Cause| match stdout_is_read() {
        true => answer(protocol, turn, cause),
        false => Answer {
            note: None, record: Vec::new(), code: 2, log: format!("goodfence stop hook: {}", cause.sentence()).into_bytes(),
        },
    };
    LastWord { failed: of(Cause::Engine), late: of(Cause::Deadline) }
}

/// A hook that dies, or that is not done after its budget and the delivery, still answers. Before the state folder is
/// asked, nothing says that the agent was told, so it is told.
pub(super) fn install(protocol: WireProtocol, args: &StopArgs) {
    last_word::install(gate::worker_budget(args) + Duration::from_secs(1), words(protocol, &|_| Turn::Tell(None)));
}

/// Called at the start, and again once the message of the host has named the conversation.
pub(super) fn prepare(protocol: WireProtocol, host: &str, payload: &HookPayload, root: &Path) {
    let nudged = matches!(protocol, WireProtocol::AgyContinue | WireProtocol::CursorFollowup | WireProtocol::AgentStopBlock);
    if !last_word::installed() || !nudged {
        return; // The first word stays right for a host that ends the turn, and without a host.
    }
    let (host, id, new_turn, root) = (host.to_owned(), payload.session_id.clone(), payload.new_turn, root.to_path_buf());
    let known = gate::bounded(Instant::now() + Duration::from_millis(300), move || {
        let memory = Conversation::at(None, &host, id.as_deref(), &workspace(&root));
        last_word::prepare(words(protocol, &|cause| match &memory {
            // Without a place for the proof, a fault that stays would be told for ever.
            Ok(memory) if new_turn == Some(true) || memory.writable() => memory.turn(cause, new_turn),
            _ => Conversation::by_host(new_turn),
        }));
    });
    if known.is_none() {
        last_word::prepare(words(protocol, &|_| Conversation::by_host(new_turn)));
    }
}
