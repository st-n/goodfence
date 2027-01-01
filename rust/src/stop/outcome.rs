#![forbid(unsafe_code)]
//! What one Stop found out. A check that could not run is an answer of its own, never a clean one.

use super::display::safe_display_text;
use super::state::BlockCounts;
use crate::types::{ErrorKind, FenceError};
use std::fs;
use std::path::PathBuf;

const MAX_DETAIL: usize = 1024;

/// Why nothing was judged. The list is closed and every text is fixed: a path or an error text would let a repository
/// speak to the agent, and would turn each new wording into a new notice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Payload,
    Settings,
    Repository,
    Target,
    Policy,
    Update,
    Attachment,
    Refused,
    Access,
    Folders,
    Busy,
    State,
    Deadline,
    Engine,
    Turns,
}

impl Cause {
    pub const ALL: [Self; 15] = [
        Self::Payload, Self::Settings, Self::Repository, Self::Target, Self::Policy, Self::Update, Self::Attachment,
        Self::Refused, Self::Access, Self::Folders, Self::Busy, Self::State, Self::Deadline, Self::Engine, Self::Turns,
    ];

    /// `(name, what happened, the step that helps)`. A test takes each step in the state that it is for.
    const fn texts(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Payload => (
                "payload",
                "goodfence cannot read the message of the agent app, or the message names no folder",
                "`goodfence hook test --host claude-code --preview` (with the name of the app) shows whether goodfence \
                 itself works; if it passes, goodfence or the app needs an update",
            ),
            Self::Settings => (
                "settings",
                "this clone has a Git setting that goodfence does not support",
                "`git config --local --list` shows the settings; remove `diff.external` or an unknown \
                 `extensions` entry, or use the check in CI",
            ),
            Self::Repository => (
                "repository",
                "the Git data of this clone is missing or damaged, or has a form that goodfence cannot read",
                "`git fsck` names the damage, if there is any; a fresh clone helps",
            ),
            Self::Target => (
                "target",
                "the protected branch is not known or missing here, or shares no commit with this branch",
                "if it is not known, `git remote set-head origin BRANCH` or `target` in `.goodfence/config.toml` names it; else run \
                 `git fetch`, then merge the protected branch into this one, with `--allow-unrelated-histories` if they share no commit",
            ),
            Self::Policy => (
                "policy",
                "the goodfence policy is missing or not committed here, or is not on the protected branch",
                "`git log --oneline --all -- .goodfence` shows whether and where it is committed; the owner commits it and merges it into the \
                 protected branch",
            ),
            Self::Update => (
                "update",
                "the goodfence policy here needs a newer goodfence",
                "update goodfence, do not edit the policy; `goodfence upgrade` prints the command",
            ),
            Self::Attachment => (
                "attachment",
                "the note about this clone in `.git/goodfence-attached.json` is damaged or names another target",
                "delete that file; a policy in the repository works without it",
            ),
            Self::Refused => (
                "refused",
                "the check refused this repository",
                "`goodfence check` prints the reason; if that is the Git configuration, look for a `filter` in `.gitattributes`",
            ),
            Self::Access => (
                "access",
                if cfg!(windows) {
                    "other users can write to this folder or to one above it, or goodfence may not read it"
                } else {
                    "other users can write to this folder, a folder above it belongs to one of them or can be changed by them, or \
                     goodfence has no right to open a folder or file that it needs"
                },
                if cfg!(windows) {
                    "`icacls` with the name of the folder shows the rights; a folder below your user folder has the right ones, \
                     one made directly on the drive has not"
                } else {
                    "`goodfence check` names the folder or file; `ls -ld . .git ..` shows who may do what, and `chmod go-w . .git` takes the \
                     right to write from other users"
                },
            ),
            Self::Folders => (
                "folders",
                "goodfence could not look into every folder below the one that the agent was started in",
                "start the agent in the repository that it works on",
            ),
            Self::Busy => (
                "busy",
                "files, branches or packs of Git changed during the check",
                "wait until no Git command runs; if it stays, `git fsck` names what is missing",
            ),
            Self::State => (
                "state",
                "goodfence cannot use its private state folder",
                "`goodfence doctor --install` names the reason",
            ),
            Self::Deadline => (
                "deadline",
                "the check did not finish in time",
                "`goodfence check` runs without a time limit",
            ),
            Self::Engine => (
                "engine",
                "the goodfence program failed",
                "`goodfence check` shows whether it fails outside the hook too",
            ),
            Self::Turns => (
                "turns",
                "findings remain, and this repository had 32 correction rounds without a clean check",
                "`goodfence check` lists the findings",
            ),
        }
    }

    pub const fn id(self) -> &'static str {
        self.texts().0
    }

    pub const fn what(self) -> &'static str {
        self.texts().1
    }

    /// The same for the agent and for the user. It holds no text from the repository.
    pub fn sentence(self) -> String {
        self.sentence_for(None)
    }

    pub fn sentence_for(self, host: Option<&str>) -> String {
        let (_, what, step) = self.texts();
        let step = match (self, host) {
            (Self::Payload, Some(host)) => {
                let host = if host == "claude" { "claude-code" } else { host };
                format!(
                    "`goodfence hook test --host {host} --preview` shows whether goodfence \
                     itself works; if it passes, goodfence or the app needs an update"
                )
            }
            _ => step.to_owned(),
        };
        let state = match self {
            Self::Turns => "this work was checked",
            // The comparison with the start of the conversation needs the folder.
            Self::State => "this work was checked without findings, but only in part",
            _ => "this work was NOT checked",
        };
        format!("{state}: {what}. Next step: {step}.")
    }

    /// What an agent reads, once.
    pub fn notice(self) -> String {
        self.notice_for(None)
    }

    pub fn notice_for(self, host: Option<&str>) -> String {
        let task = if self == Self::Turns {
            "Tell the user which findings are open, with the next step."
        } else {
            "This is not a pass. If one of your changes caused it, undo that change. Otherwise change nothing, and tell \
             the user this message with the next step."
        };
        format!("goodfence stop hook: {} {task} This message comes once, the next stop is let through.", self.sentence_for(host))
    }

    /// The reason that a user reads where the host ends the turn.
    pub fn halt(self, detail: &str) -> String {
        self.halt_for(None, detail)
    }

    pub fn halt_for(self, host: Option<&str>, detail: &str) -> String {
        format!("{} ({detail})", self.sentence_for(host))
    }

    /// The class of an error that ended the inspection of the repository or its check.
    pub fn of(error: &FenceError) -> Self {
        let code = error.code.strip_prefix("goodfence-").unwrap_or(error.code);
        let any = |prefixes: &[&str]| prefixes.iter().any(|p| code.starts_with(p));
        match code {
            "stop-timeout" => Self::Deadline,
            "policy-churn" => Self::Busy,
            "checker-error" | "git-owner" => Self::Refused,
            "io-access" | "discover-access" => Self::Access,
            "policy-newer" => Self::Update,
            "policy-target" | "git-ref" | "git-head" | "target-missing" | "target-ambiguous" => Self::Target,
            _ if any(&["payload-", "stdin-"]) => Self::Payload,
            _ if any(&["marker-"]) => Self::Attachment,
            _ if any(&["policy-", "baseline-"]) => Self::Policy,
            _ if any(&["checker-", "stop-", "spawn", "wait", "pipe", "job-", "exe-", "current-exe", "ancestor-", "thread"]) => {
                Self::Engine
            }
            _ => match error.kind {
                ErrorKind::ConcurrentChurn => Self::Busy,
                ErrorKind::UnsafeAcl | ErrorKind::CustodyEscape => Self::Access,
                ErrorKind::UnsafeConfig => Self::Settings,
                // The Git data is in order; the check names the file.
                ErrorKind::UnsafePathName => Self::Refused,
                _ => Self::Repository,
            },
        }
    }
}

/// The proof that an answer reached the host: a note that is written after it. Until then an empty file holds its place.
#[derive(Clone, Debug)]
pub(super) struct Receipt(pub(super) Option<(PathBuf, String)>);

impl Receipt {
    pub(super) fn settle(self, delivered: bool) {
        let Some((path, text)) = self.0 else { return };
        let _ = if delivered { fs::write(path, text) } else { fs::remove_file(path) };
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Checked, and nothing was found.
    Clean,
    /// Nothing to check: not a repository with goodfence, or a turn that the user or the host ended.
    NotApplicable,
    /// The agent has to go on.
    Findings,
    /// Findings remain, but the limit of blocks is reached. The last block said so.
    GivenUp(String),
    /// Nothing was judged. The text is for people and logs, the cause for the agent.
    Undecided(Cause, String),
}

#[derive(Clone, Debug)]
pub struct StopOutcome {
    pub verdict: Verdict,
    pub host: Option<&'static str>,
    pub child_pid: Option<u32>,
    pub report_digest: Option<String>,
    pub session_id: Option<String>,
    pub block_counts: Option<BlockCounts>,
    pub stderr_summary: String,
    /// For the person, beside an answer that lets the agent stop.
    pub notice: Option<String>,
    /// What to note once the answer is out.
    pub(super) receipt: Option<Receipt>,
}

impl StopOutcome {
    pub fn new(verdict: Verdict) -> Self {
        let mut outcome = Self {
            verdict: Verdict::Clean, host: None, child_pid: None, report_digest: None, session_id: None, block_counts: None,
            stderr_summary: String::new(), notice: None, receipt: None,
        };
        outcome.set(verdict);
        outcome
    }

    pub fn undecided(cause: Cause, detail: impl Into<String>) -> Self {
        Self::new(Verdict::Undecided(cause, detail.into()))
    }

    pub fn failed(error: &FenceError) -> Self {
        Self::undecided(Cause::of(error), error.message.as_str())
    }

    /// A terminal answer says why on stderr too. Its text is safe to print and never empty.
    pub(super) fn set(&mut self, mut verdict: Verdict) {
        if let Verdict::GivenUp(text) | Verdict::Undecided(_, text) = &mut verdict {
            *text = safe_display_text(text).chars().take(MAX_DETAIL).collect();
            if text.trim().is_empty() {
                *text = "Stop hook failed".into();
            }
            self.stderr_summary = format!("goodfence stop hook: {text}");
        }
        self.verdict = verdict;
    }

    /// Without a host, only a clean or needless check exits 0.
    pub fn exit_code(&self) -> i32 {
        match self.verdict {
            Verdict::Clean | Verdict::NotApplicable => 0,
            Verdict::Findings | Verdict::GivenUp(_) | Verdict::Undecided(..) => 2,
        }
    }

    pub(super) fn notice_line(&self) -> Option<String> {
        self.notice.as_ref().map(|notice| format!("goodfence: {}", safe_display_text(notice)))
    }

    /// For logs, and for people without an agent app: the detail, then what to do.
    pub(super) fn log(&self) -> String {
        match self.verdict {
            Verdict::Undecided(cause, _) => format!("{}\ngoodfence stop hook: {}", self.stderr_summary, cause.sentence_for(self.host)),
            _ => self.stderr_summary.clone(),
        }
    }

    /// The reason to end the turn where a host can do that, instead of another round.
    pub fn halt_cause(&self) -> Option<&str> {
        match &self.verdict {
            Verdict::GivenUp(text) | Verdict::Undecided(_, text) => Some(text),
            Verdict::Clean | Verdict::NotApplicable | Verdict::Findings => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_cause_has_its_own_name_and_a_fixed_text_that_fits_a_record() {
        let mut names = std::collections::BTreeSet::new();
        for cause in Cause::ALL {
            let text = cause.notice();
            assert!(names.insert(cause.id()) && cause.id().bytes().all(|b| b.is_ascii_lowercase()), "{cause:?}");
            assert!(text.is_ascii() && text.len() < 900, "{cause:?}: {text}");
            // Two causes stand for a check that did run.
            assert_eq!(text.contains("NOT checked"), !matches!(cause, Cause::Turns | Cause::State), "{cause:?}: {text}");
            assert_eq!(text.contains("undo"), cause != Cause::Turns, "{cause:?}: {text}");
            // Claude Code takes these words for a missing hook and lets the agent stop.
            assert!(!text.contains("no such file") && !text.contains("can't open"), "{cause:?}");
        }
    }
}
