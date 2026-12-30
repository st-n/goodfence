//! Roles that an engine gives to a file, as rules name them.
use crate::types::FenceResult;
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Runtime,
    Editor,
    Tests,
    Default,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Editor => "editor",
            Self::Tests => "tests",
            Self::Default => "default",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Roles {
    pub source: BTreeSet<Role>,
    pub destination: BTreeSet<Role>,
}

/// Whether `from_role` of a rule takes the file that asks. `roles` is `None` for a file that the engine does not know.
/// `editor_guard` is that of the reference and can change the role.
pub(super) fn takes_source(from_role: Role, roles: Option<&Roles>, editor_guard: bool) -> FenceResult<bool> {
    Ok(roles.is_some_and(|roles| {
        // Runtime code inside `#if UNITY_EDITOR` is only ever compiled for the editor.
        let is_moved = editor_guard && roles.source.contains(&Role::Runtime);
        match from_role {
            Role::Runtime if is_moved => false,
            Role::Editor if is_moved => true,
            role => roles.source.contains(&role),
        }
    }))
}

/// Whether `to_role` of a rule takes the file that is asked for.
pub(super) fn takes_destination(to_role: Role, roles: Option<&Roles>) -> FenceResult<bool> {
    Ok(roles.is_some_and(|roles| roles.destination.contains(&to_role)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_editor_guard_turns_runtime_into_editor() {
        let roles = |source: &[Role]| Roles { source: source.iter().copied().collect(), destination: [Role::Tests].into() };
        let runtime = roles(&[Role::Runtime, Role::Default]);
        let takes = |role, roles: &Roles, guard| takes_source(role, Some(roles), guard).unwrap();
        for (role, plain, guarded) in [
            (Role::Runtime, true, false), (Role::Editor, false, true), (Role::Default, true, true), (Role::Tests, false, false),
        ] {
            assert_eq!((takes(role, &runtime, false), takes(role, &runtime, true)), (plain, guarded), "{role:?}");
        }
        assert!(!takes(Role::Editor, &roles(&[Role::Tests]), true));
        assert!(!takes_source(Role::Runtime, None, false).unwrap());
        assert!(takes_destination(Role::Tests, Some(&runtime)).unwrap());
        assert!(!takes_destination(Role::Runtime, Some(&runtime)).unwrap());
        assert!(!takes_destination(Role::Runtime, None).unwrap());
    }
}
