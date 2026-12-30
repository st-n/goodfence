#![forbid(unsafe_code)]
//! Read-only W1 verb helpers.

pub mod accept;
pub mod allowlist_hash;
pub mod attach;
pub mod bug_report;
pub mod cpp_import;
pub mod detach;
pub mod doctor_repo;
pub mod facts;
pub mod impact;
pub mod import_session;
pub(crate) mod init;
pub mod migrate;
pub mod removed;
pub mod report;
pub mod review;
pub mod stop_aliases;
pub mod unity_import;

/// One stable line for every command that there is not.
pub(crate) fn unsupported(command: &str) -> i32 {
    eprintln!(
        "goodfence-unsupported-native: {}: there is no such command, `goodfence --help` names all of them",
        crate::stop::safe_display_text(command)
    );
    2
}
