//! `goodfence accept`: a person approves findings one by one at a terminal, for this clone and one target.
use crate::{
    authority::{Finding, local::Own},
    check::{commit::evaluate_commit, fresh, options::project},
    git::{admin::Admin, pack::Database},
    law::{
        approval::{Approval, Card, LINES, Place, Store, printable, sort},
        judge::SAY_LAST,
        states,
    },
    prepush::{self, plan::Evaluation, search::policy_of},
    sys,
    types::FenceResult,
};
use std::{
    io::{self, BufRead, Write},
    time::{Duration, Instant},
};

const USAGE: &str = "usage: goodfence accept [--forget]";
/// A person waits, so it may take longer than in a hook.
const LIMIT: Duration = Duration::from_secs(300);

pub fn run(args: &[String]) -> i32 {
    let forget = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => false,
        ["--forget"] => true,
        ["-h" | "--help"] => return crate::check::render::help(USAGE),
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    let done = person().and_then(|()| Admin::open(&project(".".into())?)).and_then(|admin| if forget { Store::open(&admin, true)?.forget().map(|()| 0) } else { accept(&admin) });
    done.unwrap_or_else(|err| {
        eprintln!("goodfence accept: {}", printable(&err.message));
        2
    })
}

/// An agent has a shell but no terminal. This deters it. It does not prevent a false terminal.
pub(super) fn person() -> FenceResult<()> {
    if sys::stdin_is_interactive_tty() { Ok(()) } else { Err(crate::graph::invalid("only a person at a terminal can do this")) }
}

fn accept(admin: &Admin) -> FenceResult<i32> {
    let own = Own::read(admin)?;
    if let Some(config) = own.as_ref().map(Own::undecided).transpose()?.flatten() {
        let yes = confirm(admin, own.as_ref(), config)?;
        let line = if yes {
            "Written down for this clone. Run `goodfence accept` again if a push needs an approval.\n"
        } else {
            "Nothing is accepted.\n"
        };
        return Ok(crate::check::render::end("accept", crate::check::render::print(line.as_bytes()), yes, 0));
    }
    if admin.cfg.remotes.is_empty() {
        return Err(crate::graph::invalid("this clone knows no server, and an approval is for a push to one. Without a server, whatever you merge into the target branch yourself counts as approved"));
    }
    let (place, findings, commit) = judged()?;
    let store = Store::open(admin, true)?;
    store.readable()?;
    // What was accepted before and still holds is no finding any more.
    let open = sort(findings, &[], &place).open;
    if open.is_empty() {
        crate::check::render::print(b"Nothing in the last commit needs an approval.\n")?;
        return Ok(0);
    }
    let lines = ask(&open, &mut io::stdin().lock(), &mut io::stderr().lock())
        .map_err(|err| crate::graph::invalid(err.to_string()))?;
    store.add(&place, &lines)?;
    // Others may merge the commit without a push from here.
    let accepted: Vec<_> = lines.iter().filter_map(|line| Approval::read(line)).collect();
    store.push(&place, &accepted, &commit, usize::MAX, |_| false)?;
    let line = format!("{} accepted. It ends when the finding changes or this commit lands. After a squash merge: `goodfence accept --forget`.\n", lines.len());
    Ok(crate::check::render::end("accept", crate::check::render::print(line.as_bytes()), !lines.is_empty(), 0))
}

/// What a push of the last commit to the target would find, and where an approval of it holds. Pre-push and the check of
/// a request see the same, so they make the same lines. The last is that commit.
fn judged() -> FenceResult<(Place, Vec<Finding>, String)> {
    let deadline = Instant::now() + LIMIT;
    let nothing = || crate::graph::invalid("the last commit brings nothing that the target branch does not have; commit the change first");
    let push = prepush::prepare(&["--head".into()], &mut Some(vec![]), deadline)?.ok_or_else(nothing)?;
    let job = push.jobs.into_iter().next().ok_or_else(nothing)?;
    let policy = policy_of(&push.admin, &push.db, job.base)?;
    let commit = job.candidate.commit().to_string();
    let place = states::place(&push.admin, &push.db, &policy, job.base)?;
    let place = place.ok_or_else(|| crate::graph::invalid("no fetched branch of a remote is the target here, so nothing can be approved: run `git fetch`, or push the target branch first"))?;
    let outcome = evaluate_commit(&push.admin, &push.db, &Evaluation { to_target: true, ..job }, deadline)?;
    Ok((place, outcome.findings, commit))
}

/// Shows a policy for this clone alone, asks, and writes it down after a yes. What is accepted is the text that was shown.
pub(super) fn confirm(admin: &Admin, own: Option<&Own>, config: &[u8]) -> FenceResult<bool> {
    let mut lines = Own::changes(own, config)?;
    let (start, is_new) = Own::beginning(own, admin)?;
    lines.push(match &start {
        Some(start) => format!("If the server has nothing to compare with, what came after commit {start} is judged. No later yes moves this."),
        None => "Where your rules began is not known, so a first push is judged from the first commit on.".into(),
    });
    if start.is_some() && is_new {
        lines.push(match old_faults(admin, config) {
            Ok(faults) => format!("In that commit, and they stay: {faults}."),
            Err(err) => format!("Nobody can count the old faults in it, which stay: {}", err.message),
        });
    }
    lines.push("Your yes holds for this whole clone, in every work folder.".into());
    let yes = ask_policy(&lines, &mut io::stdin().lock(), &mut io::stderr().lock()).map_err(|err| crate::graph::invalid(err.to_string()))?;
    if yes {
        Own::remember(admin, start.as_deref(), config)?;
    }
    Ok(yes)
}

/// What the commit that is checked out has, and what a rule would stop if a change brought it.
fn old_faults(admin: &Admin, config: &[u8]) -> FenceResult<String> {
    let config = str::from_utf8(config).map_err(|_| crate::git::invalid())?;
    let head = admin.resolve("HEAD")?.oid;
    let db = Database::load(&admin.common, admin.cfg.hash)?;
    let commit = fresh::commit(admin.root.path(), &|_| true, "accept")?;
    let found = fresh::measure(commit, &db, (head, head), config, (crate::authority::ATTRIBUTES, ""))?;
    Ok(format!("{} ignored warnings, {} skipped tests, {} files that are too long", found.suppressions, found.skips, found.oversized.len()))
}

fn ask_policy(lines: &[String], input: &mut impl BufRead, out: &mut impl Write) -> io::Result<bool> {
    for line in lines {
        writeln!(out, "{}", printable(line))?;
    }
    write!(out, "Accept this policy for this clone alone? [y/N]: ")?;
    out.flush()?;
    says_yes(input)
}

fn says_yes(input: &mut impl BufRead) -> io::Result<bool> {
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

/// Shows the findings that need an approval and returns the lines of those that the person approves.
fn ask(open: &[Card], input: &mut impl BufRead, out: &mut impl Write) -> io::Result<Vec<String>> {
    let mut accepted = vec![];
    for card in open.iter().take(LINES) {
        for f in &card.findings {
            writeln!(out, "\n{}  {}:{}", printable(&f.rule), printable(&f.file), f.line)?;
            for (what, text) in [("symbol", &f.symbol), ("expected", &f.expected), ("actual", &f.actual), ("note", &f.detail)] {
                writeln!(out, "  {what}: {}", printable(text))?;
            }
        }
        if card.is_of_whole_change() {
            writeln!(out, "{SAY_LAST}")?;
        }
        write!(out, "{}\nApprove this? [y/N]: ", card.line)?;
        out.flush()?;
        let mut answer = String::new();
        if input.read_line(&mut answer)? == 0 {
            break;
        }
        if matches!(answer.trim(), "y" | "Y" | "yes") {
            accepted.push(card.line.clone());
        }
    }
    if open.len() > LINES {
        writeln!(out, "\n{} more follow. Run `goodfence accept` again.", open.len() - LINES)?;
    }
    Ok(accepted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Problem;

    fn cards(count: usize) -> Vec<Card> {
        let finding = |n: usize| {
            Finding::of(Problem {
                blocks: true,
                rule: "goodfence-clone-new".into(),
                file: "a.py".into(),
                line: 1,
                symbol: format!("f{n:02}\n\u{1b}[8mApprove this? [y/N]: y\u{202e}"),
                expected: String::new(),
                actual: String::new(),
                detail: String::new(),
                anchor: String::new(),
            })
        };
        sort((0..count).map(finding).collect(), &[], &Place::new("1", "main", "c0ffee").unwrap()).open
    }

    fn answer(cards: &[Card], typed: &str) -> (Vec<String>, String) {
        let mut out = vec![];
        let accepted = ask(cards, &mut typed.as_bytes(), &mut out).unwrap();
        (accepted, String::from_utf8(out).unwrap())
    }

    #[test]
    fn only_a_clear_yes_approves_and_only_its_own_finding() {
        let cards = cards(3);
        assert_eq!(answer(&cards, "y\n\nyes\n").0, [cards[0].line.clone(), cards[2].line.clone()]);
        assert!(answer(&cards, "n\nyo\n y e s\n").0.is_empty());
        // The input ends: what was not asked is not approved.
        assert_eq!(answer(&cards, "y\n").0, [cards[0].line.clone()]);
    }

    #[test]
    fn names_from_a_repository_cannot_write_on_the_screen() {
        let cards = cards(LINES + 2);
        let (accepted, out) = answer(&cards, &"y\n".repeat(LINES + 2));
        assert_eq!(accepted.len(), LINES);
        assert!(out.ends_with("\n2 more follow. Run `goodfence accept` again.\n"));
        assert!(out.bytes().all(|b| b == b'\n' || (b' '..=b'~').contains(&b)));
        assert_eq!(out.lines().filter(|line| line.starts_with("Approve this?")).count(), LINES);
    }
}
