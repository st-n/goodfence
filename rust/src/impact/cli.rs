#![forbid(unsafe_code)]
//! Native `goodfence impact --enable-local | --disable-local | --reset-local` (`impact.py:_admin`).

use super::ledger::{LEDGER, SALT, Salt};
use super::state::{self, COUNTS, Consent, ENABLED, VETOED, refuse};
use crate::custody::state::state_base;
use crate::git;
use crate::sys;
use crate::types::FenceResult;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(10);
const ADMIN: [&str; 3] = ["--enable-local", "--disable-local", "--reset-local"];
/// What a person agrees to. `docs/IMPACT.md` shows the same lines.
pub(crate) const ENABLE_COPY: [&str; 4] = [
    "Local impact history is on: what the checks found and how it ended, stored only on this machine.",
    "The files hold counts, times, rule names, and salted hashes of repository, worktree, branch, commit, file and symbol; \
     no paths, commits or code in clear text.",
    "Nothing is ever uploaded. Turn off anytime: goodfence impact --disable-local",
    "The public CI Scoreboard is separate and stays off unless you set it up in a repository.",
];
const REPORT: [&str; 3] = ["--root", "--all", "--json"];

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
    let lock = dir.state_lock_until(lock_deadline)?;
    if state::repo_veto(&cwd) { return Err(refuse("goodfence-impact-veto", VETOED)); }  // A late veto wins under the lock.
    Salt::read_or_make(&dir, &lock, lock_deadline)?;
    if state::consent(&dir) != Some(Consent::Episodes) {
        sys::atomic_write_private_with(&dir, ENABLED, Consent::EPISODES, sys::WriteBudget::Until(lock_deadline))?;
    }
    Ok(crate::check::render::end("impact", crate::check::render::print(format!("{}\n", ENABLE_COPY.join("\n")).as_bytes()), true, 0))
}

/// Revocation never creates state and acts on this OS user from any directory. Consent goes first.
fn revoke(disable: bool, reset: bool) -> FenceResult<i32> {
    if state::is_missing(&state_base(false)?) { return Ok(0); }
    let dir = state::open_state(None, false)?;
    let _lock = dir.state_lock_until(Instant::now() + WAIT)?;
    // The salt goes last: without it nobody can tell what an episode that is still there was about.
    for name in [(disable, ENABLED), (reset, COUNTS), (reset, LEDGER), (reset, SALT)].iter().filter(|(on, _)| *on).map(|(_, n)| *n) {
        if git::entry(&dir, name)?.is_none() { continue; }
        let (file, _) = dir.open_child_file(name, None)?;
        sys::verify_private_leaf(&file).map_err(|_| refuse("goodfence-impact-unsafe", &format!("refusing unsafe local metrics file {name:?}")))?;
        dir.unlink_child(name)?;
    }
    Ok(0)
}
