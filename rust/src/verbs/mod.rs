#![forbid(unsafe_code)]
//! Read-only W1 verb helpers.

use crate::git::admin::Admin;
use crate::stop::authority::discover_git_toplevel;
use std::path::Path;

pub mod policy_status;
pub mod stop_aliases;

/// Validate the caller's exact checkout. Never substitute an ancestor or select a pin.
fn open_status_checkout(root: &Path) -> Result<Admin, &'static str> {
    let top = discover_git_toplevel(root).map_err(|_| "unsupported or missing folder")?;
    let parent = root.parent().ok_or("repository required")?;
    if top.as_deref() != Some(root)
        || discover_git_toplevel(parent)
            .map_err(|_| "uncertain ancestry")?
            .is_some()
    {
        return Err("expected an unambiguous top-level checkout");
    }
    let admin = Admin::open(root).map_err(|_| "unsupported repository binding")?;
    if !admin.matches_environment() || admin.git.path() != root.join(".git") {
        return Err("expected own same-directory repository");
    }
    Ok(admin)
}
