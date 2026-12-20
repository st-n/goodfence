#![forbid(unsafe_code)]
//! Read-only authority. Policy bytes remain available for canonical preview verification.
pub(crate) mod bootstrap;
mod diff;
mod findings;
pub mod local;
mod lockfiles;
mod policy;
mod rekey;
pub mod script;
pub(crate) mod skips;
mod types;
pub(crate) use diff::{added_line_numbers, added_lines_for};
pub use diff::compare;
#[cfg(test)]
pub(crate) use diff::compare_with_added;
pub(crate) use diff::compare_with_skips;
pub use policy::{Config, FILES, Policy, Scan, date, guarded};
pub use rekey::rekey_preview;
pub(crate) use types::{CompareScans, DiffLines, ExtraSkips};
pub use types::{Finding, Outcome, non_waivable};
