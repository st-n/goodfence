use crate::{
    authority::Outcome,
    check::report::Report,
    graph::{ascii, invalid},
    types::{FenceError, FenceResult},
};
use serde::Serialize;

#[derive(Serialize)]
struct Verdict<'a> {
    #[serde(flatten)]
    outcome: &'a Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease: Option<Lease<'a>>,
}

#[derive(Serialize)]
struct Lease<'a> {
    base: Option<&'a str>,
    touched_files: Option<usize>,
}

#[derive(Serialize)]
struct Refusal<'a> {
    ok: bool,
    error: &'a str,
    hard_fail: u32,
    warn: u32,
    findings: [(); 0],
}

pub(super) fn report(report: &Report, outcome: &Outcome) -> FenceResult<String> {
    // Without a base, the lease gave no verdict and nothing was counted.
    let lease = report.lease.as_ref().map(|(base, touched)| {
        let base = Some(base.as_str()).filter(|base| !base.is_empty());
        Lease { base, touched_files: base.map(|_| touched.len()) }
    });
    document(&Verdict { outcome, lease })
}

pub(super) fn refusal(refusal: &FenceError) -> FenceResult<String> {
    document(&Refusal { ok: false, error: &refusal.message, hard_fail: 0, warn: 0, findings: [] })
}

/// JSON as Python prints it: two spaces, ASCII only.
pub(super) fn document(value: &impl Serialize) -> FenceResult<String> {
    Ok(ascii(&serde_json::to_string_pretty(value).map_err(|e| invalid(e.to_string()))?) + "\n")
}
