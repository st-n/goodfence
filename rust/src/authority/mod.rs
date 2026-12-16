#![forbid(unsafe_code)]
//! Read-only authority. Policy bytes remain available for canonical preview verification.
mod diff;
mod findings;
mod lockfiles;
mod policy;
mod rekey;
pub use diff::compare;
pub(crate) use diff::{DiffLines, compare_with_added};
pub(crate) use findings::added_line_numbers;
pub use findings::{Finding, Outcome, non_waivable};
pub use policy::{Config, FILES, Policy, Scan, date, guarded};
pub use rekey::rekey_preview;
