#![forbid(unsafe_code)]

//! Path portability, SEC-03 confinement, ACL ladder, and bounded walk (owned by Lane I).

pub mod acl;
pub(crate) mod home;
pub(crate) mod metadata;
pub(crate) mod open;
pub mod paths;
pub(crate) mod state;
pub mod walk;

pub use acl::{AclReport, assert_confined, check_host_acls};
pub use paths::{matches_security_glob, validate_repo_path_component, validate_tree_paths};
pub use walk::walk_worktree;

#[cfg(test)]
#[path = "../../../tests/ng/I/mod.rs"]
mod ng_i_tests;
