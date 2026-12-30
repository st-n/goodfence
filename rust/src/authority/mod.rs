#![forbid(unsafe_code)]
//! Read-only authority. Policy bytes remain available for canonical preview verification.
pub(crate) mod bootstrap;
mod diff;
mod findings;
pub mod layers;
pub(crate) mod fresh;
pub mod local;
mod lockfiles;
mod packed;
mod policy;
mod recount;
pub(crate) mod rekey;
pub mod script;
pub(crate) mod skips;
pub(crate) mod test_integrity;
mod test_integrity_cfamily;
mod test_integrity_expr;
pub(crate) mod test_integrity_scan;
mod types;
pub(crate) mod words;
pub(crate) use diff::{added_line_numbers, added_lines_for};
pub use diff::compare;
#[cfg(test)]
pub(crate) use diff::compare_with_added;
pub(crate) use diff::{compare_with_skips, compare_with_skips_and_junit};
pub(crate) use policy::{OLDER_LOCAL, OLDER_LOCAL_JUDGED, OLDER_SETTINGS, no_baseline, not_carried_out, syntax};
pub use policy::{Config, FILES, Policy, Scan, date};
pub(crate) use policy::{NEWER, refuse_newer};
pub(crate) use packed::compression;
pub(crate) use recount::no_longer_excepted;
pub(crate) use rekey::quote;
pub(crate) use types::{CompareScans, DiffLines, EvalExtras, ExtraSkips, NOT_COMPARED, SUBMODULE, UNREADABLE};
pub(crate) use types::{hides_more, is_known_before, renamed_files};
pub use types::{Finding, Outcome, non_waivable};

/// `init` creates this one too. It keeps the bytes of the others, so it is no change to the code.
pub(crate) const ATTRIBUTES: &str = ".goodfence/.gitattributes";

/// Whether a change repairs or completes the policy and leaves everything else alone.
pub(crate) fn is_policy_only(changed: &std::collections::BTreeSet<String>) -> bool {
    changed.iter().all(|path| path == ATTRIBUTES || FILES.contains(&path.as_str()))
}
