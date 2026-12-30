//! The claim rules of `V0140_SPEC_LOCKED.md` P4.3, evaluated at the object's **server-recorded creation
//! time**, never the settle job's clock and never a time the uploader chose.

use std::collections::BTreeSet;

use crate::encode::{is_id, is_lower_hex};
use crate::jwt::Claims;
use crate::receipt::{Action, Receipt};
use crate::reject::Reject;

pub const ISSUER: &str = "https://token.actions.githubusercontent.com";
pub const AUD_PREFIX: &str = "https://github.com/st-n/goodfence/scoreboard/v1/";
pub const SUBMIT_WORKFLOW: &str = "st-n/goodfence/.github/workflows/scoreboard.yml";
pub const DELETE_WORKFLOW: &str = "st-n/goodfence/.github/workflows/scoreboard-delete.yml";
pub const MAX_AGE: i64 = 900;
pub const SKEW: i64 = 60;

#[derive(Debug, Clone)]
pub struct Policy {
    pub issuer: String,
    pub aud_prefix: String,
    pub submit_workflow: String,
    pub delete_workflow: String,
    /// Released commits of the signing workflow: tags can move, commits cannot.
    pub workflow_shas: BTreeSet<String>,
}

impl Policy {
    pub fn new(workflow_shas: impl IntoIterator<Item = String>) -> Self {
        Self {
            issuer: ISSUER.into(),
            aud_prefix: AUD_PREFIX.into(),
            submit_workflow: SUBMIT_WORKFLOW.into(),
            delete_workflow: DELETE_WORKFLOW.into(),
            workflow_shas: workflow_shas.into_iter().collect(),
        }
    }
}

fn check_time(c: &Claims, observed: i64) -> Result<(), Reject> {
    let age = observed - c.iat;
    let ok = (-SKEW..=MAX_AGE).contains(&age) && c.nbf - observed <= SKEW && observed - c.exp <= SKEW && c.exp > c.iat;
    ok.then_some(()).ok_or(Reject::TimeWindow)
}

fn check_ids(c: &Claims) -> Result<(), Reject> {
    let jti = !c.jti.is_empty() && c.jti.len() <= 128 && c.jti.bytes().all(|b| b.is_ascii_graphic());
    (is_id(&c.repository_id) && is_id(&c.repository_owner_id) && jti).then_some(()).ok_or(Reject::ClaimValue)
}

fn check_workflow(c: &Claims, action: Action, p: &Policy) -> Result<(), Reject> {
    let wanted = if action == Action::Submit { &p.submit_workflow } else { &p.delete_workflow };
    let (path, _ref) = c.job_workflow_ref.split_once('@').ok_or(Reject::Workflow)?;
    let same_repo = c.repository.split_once('/').is_some_and(|(o, r)| !o.is_empty() && !r.is_empty())
        && c.workflow_ref.strip_prefix(&c.repository).is_some_and(|rest| rest.starts_with("/.github/workflows/"));
    let pinned = is_lower_hex(&c.job_workflow_sha, &[40]) && p.workflow_shas.contains(&c.job_workflow_sha);
    (path == wanted && same_repo && pinned).then_some(()).ok_or(Reject::Workflow)
}

/// Every claim rule. `receipt_sha256` is the lowercase hex SHA-256 of the exact receipt bytes.
pub fn check(c: &Claims, receipt: &Receipt, receipt_sha256: &str, observed: i64, p: &Policy) -> Result<(), Reject> {
    if c.iss != p.issuer {
        return Err(Reject::Issuer);
    }
    if c.aud.strip_prefix(&p.aud_prefix) != Some(receipt_sha256) {
        return Err(Reject::Audience);
    }
    check_time(c, observed)?;
    check_ids(c)?;
    if c.sha != receipt.sha {
        return Err(Reject::ShaMismatch);
    }
    // Fork guard: the consent file's repository must be the repository the signed token names.
    if c.repository_id != receipt.repository_id {
        return Err(Reject::RepositoryMismatch);
    }
    check_workflow(c, receipt.action, p)?;
    if c.runner_environment != "github-hosted" {
        return Err(Reject::Runner);
    }
    if c.event_name != "workflow_dispatch" {
        return Err(Reject::Event);
    }
    // `ref` and `ref_protected` are a consistency check only: owners control their own branch protection.
    if !c.git_ref.starts_with("refs/heads/") || c.ref_protected != "true" {
        return Err(Reject::Ref);
    }
    Ok(())
}
