//! The policy without stored debt: a change must not make anything worse than the target already is.
pub mod approval;
mod copies;
mod ignores;
mod pairs;
mod silent;
pub mod judge;
pub mod policy2;
pub mod request;
pub mod returns;
pub mod states;
pub mod tests;
pub mod totals;

use crate::{
    authority::{self, Config, FILES, Scan},
    check::report::Channel,
    graph::Rule,
    resolvers::{Sources, ctx::Ctx, links::hides},
    types::FenceResult,
};
use approval::{Approval, Place};
use std::collections::BTreeSet;

/// Everything that a verdict may depend on, the same for a check, a stop and a push. `b` is the target and `c` the
/// change. Their `files` are empty and their `cfg` is the default, because the law reads the policy itself.
pub struct Judged<'a> {
    pub b: &'a Ctx<'a>,
    pub c: &'a Ctx<'a>,
    pub channel: Channel,
    /// `config.toml` on each side.
    pub raw_b: Option<&'a [u8]>,
    pub raw_c: Option<&'a [u8]>,
    pub changed: &'a BTreeSet<String>,
    /// A push of old history is compared step by step, and no step is the change that somebody makes now.
    pub is_step: bool,
    /// Equal for the same difference between the two sides, whatever else they have.
    pub change: &'a str,
    /// Today, for the exceptions of a target that still has version 1.
    pub day: &'a str,
    /// Both sides have the same files with the same bytes, so one scan shows both.
    pub is_same: bool,
    /// The part of `changed` that the target does not have.
    pub added: &'a BTreeSet<String>,
    /// The report of a test run, its name and its text.
    pub junit: Option<(&'a str, &'a [u8])>,
    pub approvals: &'a [Approval],
    /// Where they hold. `None` if this run cannot know it, and then nothing is approved.
    pub place: Option<&'a Place>,
    /// The branch that the change is for, if `b` is its last commit.
    pub branch: Option<&'a str>,
    /// Asked only if the law judges, because it reads files.
    pub returns: &'a returns::Returns<'a>,
}

/// Scans the side of `Ctx` under a policy.
pub type Scanner<'a> = dyn Fn(&Ctx<'_>, &Config) -> FenceResult<Scan> + 'a;

/// Whether this program judges a policy with `schema = 2`.
pub const READY: bool = true;

fn reads(config: &[u8]) -> bool {
    let schema = |raw| toml::from_str::<toml::Table>(raw).ok()?.get("schema")?.as_integer();
    READY && str::from_utf8(config).ok().and_then(schema) == Some(2)
}

/// Whether the law reads this policy. A guard for `schema = 1` steps aside then.
pub(crate) fn takes(policy: &Sources) -> bool {
    policy.get(FILES[0]).is_some_and(|raw| reads(raw))
}

/// Refuses a policy that only a later release reads.
pub(crate) fn refuse_newer(config: &[u8]) -> FenceResult<()> {
    if reads(config) { Ok(()) } else { authority::refuse_newer(config) }
}

/// The settings of a policy that the law reads, for whoever needs its target before anything is judged. `None` leaves the
/// policy to [`Config::parse`].
pub(crate) fn config(policy: &Sources) -> FenceResult<Option<Config>> {
    if takes(policy) { Ok(policy2::read(policy)?.map(|rules| rules.config)) } else { Ok(None) }
}

/// What somebody judges. What the change leaves out is still judged by the policy of the target, if the law reads one of
/// the two. A policy of the change that nobody can read leaves nothing out.
pub(crate) struct Scope {
    target: Option<Config>,
    change: Option<Config>,
}

impl Scope {
    pub fn new(target: &Sources, change: &Sources) -> Self {
        let both = FILES.iter().any(|path| target.contains_key(*path)) && (takes(target) || takes(change));
        Self { target: both.then(|| settings(target).ok()).flatten(), change: settings(change).ok() }
    }

    pub fn includes(&self, path: &str) -> bool {
        self.change.as_ref().is_none_or(|own| own.includes(path)) || self.target.as_ref().is_some_and(|rules| rules.includes(path))
    }

    /// The first rule for imports that `link` could keep from an answer.
    pub fn rule_behind(&self, link: &str) -> Option<&Rule> {
        let mut rules = [&self.target, &self.change].into_iter().flatten().flat_map(Config::rules);
        rules.find(|rule| hides(link, rule))
    }

    /// Whether nobody judges any file below this folder, whatever its name is.
    pub fn leaves_out(&self, folder: &str) -> bool {
        let left_out = |rules: &Config| rules.excludes_folder(folder);
        self.change.as_ref().is_some_and(left_out) && self.target.as_ref().is_none_or(left_out)
    }
}

/// The settings of any policy that this program reads. Without a file they are the standard ones.
pub(crate) fn settings(policy: &Sources) -> FenceResult<Config> {
    config(policy)?.map_or_else(|| Config::parse(policy), Ok)
}
