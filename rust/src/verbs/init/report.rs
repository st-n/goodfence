#![forbid(unsafe_code)]
//! What `goodfence init` tells the person: what is there, what would block, and what to type next.

use super::repo::{Repo, Target};
use crate::{authority::{FILES, words}, check::fresh::{Behind, Measured}, stop::safe_display_text};
use std::fmt::Write;

/// Rows of a list before the rest is only counted.
const ROWS: usize = 10;

pub(super) struct Report<'a> {
    pub repo: &'a Repo,
    pub target: &'a Target,
    /// The branch of the server that `init` would take by itself.
    pub server: Option<String>,
    pub measured: &'a Measured,
    pub fail_lines: u32,
    pub created: Vec<&'static str>,
    /// The person is not in the top folder, where the steps must be typed.
    pub elsewhere: bool,
    pub leftovers: Vec<String>,
    pub argv: &'a [String],
    /// The policy is for this clone alone.
    pub local: bool,
    pub applied: bool,
    pub windows: bool,
}

fn list(out: &mut String, rows: impl ExactSizeIterator<Item = String>) {
    let more = rows.len().saturating_sub(ROWS);
    for row in rows.take(ROWS) {
        let _ = writeln!(out, "      {}", safe_display_text(&row));
    }
    if more > 0 {
        let _ = writeln!(out, "      and {more} more");
    }
}

impl Report<'_> {
    pub fn render(&self) -> String {
        let mut out = String::from(if self.applied {
            "goodfence init: the policy (the folder .goodfence/) is written, but not in force yet\n"
        } else {
            "goodfence init: preview, nothing is written\n"
        });
        self.found(&mut out);
        self.warnings(&mut out);
        self.files(&mut out);
        if self.applied { self.next_steps(&mut out) } else { self.apply_command(&mut out) }
        out
    }

    fn found(&self, out: &mut String) {
        let m = self.measured;
        let langs: Vec<String> = m.files.iter().map(|(lang, n)| format!("{lang} {n}")).collect();
        let _ = writeln!(
            out,
            "\nProtected branch: {}\nMeasured: commit {}, {} source files{}",
            safe_display_text(&self.target.name),
            &self.repo.head.to_string()[..10],
            m.files.values().sum::<usize>(),
            if langs.is_empty() { String::new() } else { format!(" ({})", langs.join(", ")) },
        );
        if let Some(line) = &m.not_judged {
            let _ = writeln!(out, "{}", safe_display_text(line));
        }
        let _ = writeln!(
            out,
            "\nThis is there today and may stay, but later changes may not add to it:\n  muted lint warnings       {}\n  skipped tests             {}\n  files over {:<6} lines   {}",
            m.suppressions,
            m.skips,
            self.fail_lines,
            m.oversized.len()
        );
        let mut large: Vec<_> = m.oversized.iter().collect();
        large.sort_by_key(|&(path, lines)| (std::cmp::Reverse(lines), path));
        list(out, large.into_iter().map(|(path, lines)| format!("{path} ({lines} lines)")));
        let _ = writeln!(out, "  workflows not checked     {}", m.unread_workflows.len());
        list(out, m.unread_workflows.iter().map(|(path, cause)| format!("{path} ({})", words::cause(cause).unwrap_or(cause))));
        if !m.unread_workflows.is_empty() {
            out.push_str("    goodfence cannot read these. A change to one of them blocks until the owner merges it.\n");
        }
        if !m.unread_files.is_empty() {
            let _ = writeln!(out, "  files with a mistake      {}", m.unread_files.len());
            list(out, m.unread_files.iter().map(|(path, cause)| format!("{path} ({cause})")));
            out.push_str("    goodfence cannot read these in full. Whoever changes one has to repair it.\n");
        }
        if !m.submodules.is_empty() {
            let _ = writeln!(out, "  submodules                {}", m.submodules.len());
            list(out, m.submodules.iter().cloned());
            out.push_str("    What is in them is judged by a policy of their own, if they have one, and not by this one.\n");
        }
        self.links(out);
        out.push_str("\nA deleted test is only told, it blocks nothing. To let it block, write `removed = \"block\"` under `[tests]` in\n.goodfence/config.toml before the policy is merged. Later it is a change of the policy, and an owner approves it.\n");
        if m.blocks.is_empty() {
            out.push_str(if m.not_judged.is_some() {
                "\nWhat would block today: nothing in the files that goodfence reads\n"
            } else {
                "\nWhat would block today: nothing\n"
            });
            return;
        }
        let _ = writeln!(out, "\nWARNING: {} thing(s) would block the pull request with the policy:", m.blocks.len());
        list(out, m.blocks.iter().map(|f| format!("{}:{} {}: {}", f.file, f.line, f.rule, words::what(&f.file, &f.symbol, &f.expected, &f.actual))));
        out.push_str(if self.applied {
            "  Repair them and commit that. A folder that is not yours to repair can stay out: add its name to `exclude_dirs`\n  in .goodfence/config.toml.\n"
        } else {
            "  Repair them first, commit that and run init again.\n"
        });
    }

    /// A link is never followed. What it hides is said once, here, because later checks look only at changes.
    fn links(&self, out: &mut String) {
        let links = &self.measured.links;
        if links.is_empty() {
            return;
        }
        let _ = writeln!(out, "  links                     {}", links.len());
        list(out, links.iter().map(|link| {
            let what = match link.behind {
                Behind::Checked => "its files are checked where they are",
                Behind::LeftOutFile => "a file that is not checked",
                Behind::LeftOut => "a folder that is not checked",
                Behind::Outside => "not in this repository, so nobody checks what is there",
            };
            format!("{} -> {} ({what})", link.path, link.target)
        }));
        out.push_str("    goodfence follows no link. If a link should be checked as a file or folder of its own, put a copy in its place.\n");
    }

    /// A target that everybody can commit to here approves whatever is committed.
    fn warnings(&self, out: &mut String) {
        let Some(local) = self.target.local_branch() else { return };
        let checked_out = self.repo.branch.as_deref() == Some(local);
        if !checked_out && self.server.is_none() {
            return;
        }
        let local = safe_display_text(local);
        let _ = write!(
            out,
            "\nWARNING: the protected branch `{local}` {}. Whatever is committed there\ncounts as approved, also what an agent commits. ",
            if checked_out { "is the one that is checked out" } else { "is only in this clone" }
        );
        let _ = match &self.server {
            Some(name) => writeln!(out, "Better take the branch of the server: --target {}", safe_display_text(name)),
            None => writeln!(out, "Let agents work on other branches."),
        };
    }

    fn files(&self, out: &mut String) {
        out.push_str(if self.applied { "\nCreated:\n" } else { "\nWould create:\n" });
        for rel in &self.created {
            let what = match FILES.iter().position(|f| f == rel) {
                Some(_) => "the rules: protected branch, languages, limits",
                None => "keeps Git from changing the line ends of the rules",
            };
            let _ = writeln!(out, "  {rel:<26} {what}");
        }
        if !self.leftovers.is_empty() {
            out.push_str("Left from a run that was interrupted. If no other `goodfence init` runs now, delete:\n");
            list(out, self.leftovers.iter().cloned());
        }
    }

    fn apply_command(&self, out: &mut String) {
        let _ = writeln!(out, "\nNext, if this is right:\n  {}", apply_command(self.argv, self.windows));
    }

    fn word(&self, text: &str) -> String {
        word(text, self.windows)
    }

    fn next_steps(&self, out: &mut String) {
        out.push_str("\nNext, one line after the other");
        out.push_str(if self.windows { " (PowerShell or cmd):\n" } else { ":\n" });
        if self.elsewhere {
            let _ = writeln!(out, "  cd {}", self.word(&self.repo.root.display().to_string()));
        }
        if self.local {
            out.push_str("  goodfence accept\nOnly a person at a terminal can do that. Until then every check is red. Git leaves the folder .goodfence/ out,\nso nobody else gets this policy.\n\nLast, connect your coding agent. The first line only shows the plan:\n  goodfence setup\n  goodfence setup --apply\n");
            return;
        }
        let commit = "  git add .goodfence\n  git commit -m \"Add the goodfence policy\"\n";
        let remote = self.target.remote_branch();
        let branch = self.repo.branch.as_deref().map(safe_display_text);
        if let Some((remote, protected)) = remote {
            let (remote, protected) = (safe_display_text(remote), safe_display_text(protected));
            let own = branch.filter(|b| *b != protected);
            if own.is_none() {
                out.push_str("  git switch -c add-goodfence\n");
            }
            out.push_str(commit);
            if self.server.as_deref().is_some_and(|server| server != self.target.name) {
                // Before a push, the default branch of the server is the measure until a policy there names another.
                let _ = writeln!(out, "  git remote set-head {} {}", self.word(&remote), self.word(&protected));
            }
            let _ = write!(
                out,
                "  git push -u {} {}\nThen open a pull request into `{protected}` and merge it. After that:\n  git switch {}\n  git pull\n",
                self.word(&remote),
                self.word(own.as_deref().unwrap_or("add-goodfence")),
                self.word(&protected)
            );
        } else {
            out.push_str(commit);
            let protected = safe_display_text(&self.target.name);
            if branch.is_none_or(|b| b != protected) {
                let _ = writeln!(out, "Then merge this branch into `{protected}`.");
            }
        }
        out.push_str(
            "Until the policy is there, goodfence checks nothing, and its hook does not say so.\n\nLast, connect your coding agent. The first line only shows the plan:\n  goodfence setup\n  goodfence setup --apply\n",
        );
        if self.windows {
            out.push_str(
                "If Windows does not find `goodfence`, write the whole path of goodfence.exe in its place, and leave the\nfile where it is afterwards: the hook starts it from there.\n",
            );
        }
        if remote.is_some() {
            out.push_str("At GitHub, owners can let a finding through with a comment. This shows the workflow for it. Take it\nalong with the policy: later the list of owners is a change of the policy, which only an owner can merge.\n  goodfence init --workflow\n");
        }
        out.push_str("To try it: skip a test, let the agent finish, and see whether it is told to undo the skip.\n");
    }
}

pub(super) fn apply_command(argv: &[String], windows: bool) -> String {
    let mut command = String::from("goodfence init");
    for arg in argv {
        let _ = write!(command, " {}", word(arg, windows));
    }
    format!("{command} --apply")
}

/// Text from the repository as one word for the shell. cmd knows only double quotes, and PowerShell reads `$` and
/// the backtick inside them.
fn word(text: &str, windows: bool) -> String {
    let text = safe_display_text(text);
    let plain = |c: char| c.is_alphanumeric() || "/._-+:=".contains(c) || windows && c == '\\';
    if !text.is_empty() && text.chars().all(plain) {
        text
    } else if !windows {
        format!("'{}'", text.replace('\'', r"'\''"))
    } else if text.contains(['$', '`']) {
        format!("'{}'", text.replace('\'', "''"))
    } else {
        format!("\"{text}\"")
    }
}
