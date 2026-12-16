#![forbid(unsafe_code)]
//! Shared by the runtime supervisor and the build-time compiler probe.
use std::{ffi::OsStr, process::Command};

/// Sole helper allowed to instantiate `std::process::Command` in the native engine.
#[allow(clippy::disallowed_methods)]
pub(super) fn command(exe: impl AsRef<OsStr>) -> Command {
    Command::new(exe)
}
