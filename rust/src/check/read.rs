#![forbid(unsafe_code)]
//! What was read, together with what could not be read. The second half is private: whoever wants the first has to say
//! by the name of a method what happens to it. So an answer cannot leave files out without a word.

use crate::{
    authority::Outcome,
    custody::paths::is_only_a_name,
    git::status::is_elsewhere,
    law,
    resolvers::Sources,
    types::{EntryKind, ErrorKind, FenceError, FenceResult, Unreadable},
};

/// Something that was read with its policy.
pub(super) trait WithPolicy {
    fn policy(&self) -> &Sources;
    /// The policy of the target, if this is compared with one.
    fn target(&self) -> Option<&Sources> {
        None
    }
}

#[must_use]
pub(super) struct Read<T> {
    value: T,
    gaps: Vec<Unreadable>,
}

impl<T> Read<T> {
    pub fn new(value: T, gaps: Vec<Unreadable>) -> Self {
        Self { value, gaps }
    }

    /// Changes the value. The gaps stay with it.
    pub fn map<U>(self, change: impl FnOnce(T) -> FenceResult<U>) -> FenceResult<Read<U>> {
        Ok(Read { value: change(self.value)?, gaps: self.gaps })
    }

    /// The gaps stand in another answer that this one is only a part of.
    pub fn named_elsewhere(self) -> T {
        self.value
    }
}

impl<T: WithPolicy> Read<T> {
    /// For a verdict: every gap becomes a finding in the `outcome` of what `judge` returns.
    pub fn named<R>(
        mut self,
        judge: impl FnOnce(T) -> FenceResult<R>,
        outcome: impl FnOnce(&mut R) -> &mut Outcome,
    ) -> FenceResult<R> {
        let scope = law::Scope::new(self.value.target().unwrap_or(&Sources::new()), self.value.policy());
        // A repository of its own in a folder that the policy leaves out is nobody's concern.
        self.gaps.retain(|gap| !is_elsewhere(gap) || !scope.leaves_out(&gap.path));
        let mut judged = judge(self.value)?;
        outcome(&mut judged).name_unreadable(&self.gaps);
        Ok(judged)
    }

    /// For numbers and lists: each would look better than it is, so there is no answer while code may be missing. With
    /// it come the lines about everything else that was not read. `is_code` knows the files that count.
    pub fn whole(self, is_code: impl Fn(&str) -> bool) -> FenceResult<(T, Vec<String>)> {
        let config = law::settings(self.value.policy())?;
        let is_left_out = |gap: &Unreadable| {
            // Nobody knows the names in a folder that cannot be listed, so only a rule for the whole folder counts.
            let is_file = gap.kind != EntryKind::Dir;
            let is_policy = gap.path.starts_with(".goodfence/");
            config.excludes_folder(&gap.path) || is_file && !is_policy && !config.includes(&gap.path)
        };
        // A link holds no code, only a path.
        let was_read = |gap: &Unreadable| is_only_a_name(&gap.reason);
        let holds_code = |gap: &&Unreadable| {
            !was_read(gap) && (gap.kind == EntryKind::Dir || gap.kind != EntryKind::Symlink && is_code(&gap.path))
        };
        let row = |gap: &Unreadable| format!("`{}`: {}", gap.path, gap.reason);
        let counts = self.gaps.iter().filter(|gap| !is_elsewhere(gap) && !is_left_out(gap));
        let (missing, others): (Vec<_>, Vec<_>) = counts.partition(holds_code);
        if missing.is_empty() {
            let line = |gap| if was_read(gap) { row(gap) } else { format!("not read: {}", row(gap)) };
            return Ok((self.value, others.into_iter().map(line).collect()));
        }
        let rows: Vec<_> = missing.into_iter().map(row).collect();
        let why = format!("files would be missing from the answer. {}", rows.join("; "));
        Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-entry-unreadable", why))
    }
}
