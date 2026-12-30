//! The findings of `goodfence check --lease`.
use super::engine::{self, LeaseCheckArgs, LeaseCheckOutput};
use crate::{authority::Finding, check::report::Report};
use std::path::Path;

/// Adds what lies outside the lease to the result, and the lease to the report. It runs last: nobody can approve a
/// finding of a lease.
///
/// `target` is what a check with `--ci` compares with. Without `--ci` the lease is asked about the work tree.
pub fn join(report: &mut Report, lease: &Path, target: Option<&str>) {
    let Ok(outcome) = &mut report.result else { return };
    let judged = match (report.ci, target) {
        (true, Some(target)) => engine::merged(&report.root, lease, target),
        (true, None) => Err(engine::fault("goodfence-lease-base-mismatch", "there is no target that the lease could begin at")),
        (false, _) => engine::live(&LeaseCheckArgs::new(report.root.clone(), lease.into())),
    };
    let judged = judged.unwrap_or_else(|err| LeaseCheckOutput::unusable(&err));
    outcome.include(judged.problems.into_iter().map(Finding::of).collect());
    if !outcome.ok {
        outcome.notices.retain(|line| !line.starts_with("[BOOTSTRAP]"));
    }
    report.lease = Some((judged.base, judged.touched));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{authority::Outcome, check::report::Channel};

    #[test]
    fn a_lease_that_fails_takes_back_that_a_first_policy_is_fine() {
        let mut outcome = Outcome::of("team", vec![]);
        outcome.notices = vec!["[BOOTSTRAP] fine".into(), "[TIGHTENED] a limit".into()];
        let mut report = Report::new(Ok(outcome), "nowhere".into(), Channel::Check, true);
        join(&mut report, Path::new("nothing"), None);
        assert_eq!(report.lease, Some((String::new(), vec![])));
        let outcome = report.result.unwrap();
        assert_eq!((outcome.hard_fail, outcome.notices), (1, vec!["[TIGHTENED] a limit".to_owned()]));
    }
}
