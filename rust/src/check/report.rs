//! The result of a check with everything that its output, the lease and the local counts need.
use crate::{authority::Outcome, types::FenceResult};
use std::{collections::BTreeSet, path::PathBuf};

/// Who asked. A stop asks once about a removed test, a push lists it and passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Check,
    Ci,
    Stop,
    /// `to_target`: the push would change the target itself, not another branch.
    PrePush { to_target: bool },
}

#[derive(Debug)]
pub struct Report {
    pub result: FenceResult<Outcome>,
    pub root: PathBuf,
    pub ci: bool,
    /// The base commit of the lease and the files that the change touches.
    pub lease: Option<(String, Vec<String>)>,
    pub channel: Channel,
    /// The commit of the target that the change was compared with.
    pub base: Option<String>,
    /// Files of the checked commit that are empty. `None` if the work tree was checked, which can say it itself.
    pub empty: Option<BTreeSet<String>>,
    /// Whether every rule was asked. `false` if the policy itself is the problem.
    pub complete: bool,
    /// What a person let through, one line each.
    pub approved: Vec<String>,
}

impl Report {
    pub(crate) fn new(result: FenceResult<Outcome>, root: PathBuf, channel: Channel, complete: bool) -> Self {
        let approved = result.as_ref().map_or_else(|_| vec![], |outcome| outcome.waived.clone());
        Self { result, root, ci: channel == Channel::Ci, lease: None, channel, base: None, empty: None, complete, approved }
    }
}
