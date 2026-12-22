#![forbid(unsafe_code)]
//! Native `goodfence impact --enable-local | --disable-local | --reset-local` (`impact.py:_admin`).

use super::state::{self, COUNTS, ENABLED, VETOED, refuse};
use crate::git;
use crate::sys;
use crate::types::FenceResult;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(10);
const ADMIN: [&str; 3] = ["--enable-local", "--disable-local", "--reset-local"];
/// FABLE_CONSENT_LOCKED s3(a). Byte-identical to `ENABLE_COPY` in `impact.py` (`tests.rs` enforces it).
pub(crate) const ENABLE_COPY: [&str; 3] = [
    "Local impact counts are on: agent blocks and paired clears, stored only on this machine.",
    "These counts are never uploaded. Turn off anytime: goodfence impact --disable-local",
    "The public CI Scoreboard is separate and stays off unless you set it up in a repository.",
];
const REPORT: [&str; 7] = ["--root", "--since", "--max-commits", "--git-only", "--local-only", "--json", "--export-anonymous"];

/// Whether `impact` arguments ask for an administration verb, which the native engine owns.
pub(crate) fn is_admin(args: &[String]) -> bool { args.iter().any(|a| ADMIN.contains(&a.as_str())) }

fn fail(message: &str) -> i32 {
    eprintln!("goodfence impact: {}", crate::stop::safe_display_text(message));
    2
}

pub(crate) fn run(args: &[String]) -> i32 {
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let (enable, disable, reset) = (has(ADMIN[0]), has(ADMIN[1]), has(ADMIN[2]));
    let admin = [enable, disable, reset].iter().filter(|b| **b).count();
    if args.iter().any(|a| REPORT.contains(&a.as_str())) || (enable && admin > 1) {
        return fail("administration flags cannot be combined with report flags or each other");
    }
    if let Some(other) = args.iter().find(|a| !ADMIN.contains(&a.as_str())) {
        return fail(&format!("unrecognized arguments: {other}"));
    }
    match if enable { grant() } else { revoke(disable, reset) } {
        Ok(code) => code,
        Err(e) => fail(&e.message),
    }
}

fn grant() -> FenceResult<i32> {
    if !sys::stdin_is_interactive_tty() {
        eprintln!("ERROR: `goodfence impact --enable-local` requires an interactive TTY (refusing non-TTY self-approval).");
        return Ok(2);
    }
    let cwd = std::env::current_dir().map_err(|e| refuse("goodfence-impact-cwd", &e.to_string()))?;
    if state::env_veto() || state::repo_veto(&cwd) { return Err(refuse("goodfence-impact-veto", VETOED)); }
    let dir = state::open_state(None, true)?;
    let lock_deadline = Instant::now() + WAIT;
    let _lock = dir.state_lock_until(lock_deadline)?;
    if state::repo_veto(&cwd) { return Err(refuse("goodfence-impact-veto", VETOED)); }  // A late veto wins under the lock.
    if state::read_private(&dir, ENABLED, 2)?.as_deref() != Some(b"1\n") {
        sys::atomic_write_private_with(&dir, ENABLED, b"1\n", sys::WriteBudget::Until(lock_deadline))?;
    }
    println!("{}", ENABLE_COPY.join("\n"));
    Ok(0)
}

/// Revocation never creates state and acts on this OS user from any directory. Consent goes first.
fn revoke(disable: bool, reset: bool) -> FenceResult<i32> {
    if state::impact_dir_missing() { return Ok(0); }
    let dir = state::open_state(None, false)?;
    let _lock = dir.state_lock_until(Instant::now() + WAIT)?;
    for name in [(disable, ENABLED), (reset, COUNTS)].iter().filter(|(on, _)| *on).map(|(_, n)| *n) {
        if git::entry(&dir, name)?.is_none() { continue; }
        let (file, _) = dir.open_child_file(name, None)?;
        sys::verify_private_leaf(&file).map_err(|_| refuse("goodfence-impact-unsafe", &format!("refusing unsafe local metrics file {name:?}")))?;
        dir.unlink_child(name)?;
    }
    Ok(0)
}
