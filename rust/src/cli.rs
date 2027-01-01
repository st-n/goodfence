#![forbid(unsafe_code)]

use crate::{authority::Outcome, check, graph::invalid, impact::{self, episodes::{Found, Run, Seen}}, law, stop, types::{ErrorKind, FenceResult}};
use crate::check::render;
use crate::prepush::{self, plan::{Candidate, Evaluation}};
use crate::verbs;
use std::ffi::OsString;
use std::time::{Duration, Instant};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

type Verb = fn(&[String]) -> i32;

/// Commands with a file of their own. One that answers gets a row in `COMMANDS` too, with its help.
const VERBS: &[(&str, Verb)] = &[
    ("accept", verbs::accept::run),
    ("allowlist-hash", verbs::allowlist_hash::run),
    ("attach", verbs::attach::run),
    ("bug-report", verbs::bug_report::run),
    ("cpp-import", verbs::cpp_import::run),
    ("detach", verbs::detach::run),
    ("doctor", verbs::doctor_repo::run),
    ("migrate", verbs::migrate::run),
    ("policy", verbs::removed::policy),
    ("rekey", verbs::removed::rekey),
    ("report", verbs::report::run),
    ("review", verbs::review::run),
    ("unity-import", verbs::unity_import::run),
    ("variant", verbs::removed::variant),
    ("waive", verbs::removed::waive),
];

/// What each command does, for `goodfence --help` and `goodfence COMMAND --help`.
const COMMANDS: &[(&str, &str, &str)] = &[
    ("init", "create the first policy of a repository; shows it first, writes with --apply", verbs::init::USAGE),
    ("check", "check the changes of this branch against the policy", "\
goodfence check [--ci] [--target REF] [--root DIR] [--json | --format text|json|sarif]
                [--output FILE] [--lease FILE] [--junit XML] [--approvals FILE] [--as-of YYYY-MM-DD]
                [--no-cache] [--workers N]
  Compare the work tree with the protected branch and report what got worse.
  --target REF  the branch to compare with (from .goodfence/config.toml if left out)
  --ci          compare commits only, as if the branch were merged; needs --target
  --output FILE write the report to a file; a link of the checked project is refused
  --lease FILE  also report what lies outside this task lease
  --junit XML   also compare which tests ran, from a JUnit report
  --approvals FILE  with --ci: the comments of the request, as the workflow writes them
  Exit code: 0 clean, 1 findings, 2 cannot decide."),
    ("hook", "answer a coding agent that wants to stop, or check before a push", "\
goodfence hook stop [--host HOST] [--repo DIR | --root DIR]
                    [--timeout S | --deadline-ms MS] [--no-cache]
  The Stop hook. The agent program starts it; `goodfence setup` installs it.
  HOST is claude-code, codex, antigravity or another one from docs/HOOKS.md.
goodfence hook test --host HOST [--preview] [--shell cmd|powershell|pwsh|git-bash]
  Start the installed hook in a trial repository and see whether it blocks.
  It does not show that your own repository is checked.
  --preview     try the entry that `goodfence setup` would install instead
goodfence hook stop-config --host HOST [--shell cmd|powershell|pwsh|git-bash]
  Print the hook entry for the settings file of the host.
goodfence hook pre-push [--head]
  Check the commits of a push. With --head: the commit that is checked out."),
    ("accept", "approve findings one by one, for the next push to the protected branch", "\
goodfence accept [--forget]
  Shows what the last commit would be stopped for, and asks a person at a terminal about each.
  A policy that only this clone has (mode = 'local') comes first: what is new in it, and whether you accept it.
  `goodfence detach` ends such a policy.
  An approval ends when the finding changes or when it has landed. --forget takes all back."),
    ("setup", "connect coding agents: Stop hook and instructions", "\
goodfence setup [--host HOST] [--scope user|project] [--root DIR]
                [--shell cmd|powershell|pwsh|git-bash]
                [--apply | --remove | --rollback] [--plan]
                [--accept-plan SHA256] [--json]
  Without one of these three it only shows the plan. --remove takes the entries out
  again and --rollback restores the files from before. Both ask, and then
  change files without --apply.
  --root DIR    the project for --scope project (this folder if left out)
  --plan        only show what --apply, --remove or --rollback would do
  --accept-plan SHA256  do it without a question if the plan is still this one
  --json        the plan for programs"),
    ("attach", "let goodfence check this clone, and each push of it", verbs::attach::USAGE),
    ("detach", "undo attach", verbs::detach::USAGE),
    ("doctor", "check the installation and this repository", verbs::doctor_repo::USAGE),
    ("lease-check", "check that a change stays inside its task", "\
goodfence lease-check --lease FILE [--root DIR] [--json | --format text|json]
  --format json has more for programs, and exits with 2 if the lease cannot be used.
  Exit code: 0 inside, 1 outside or no usable lease, 2 a wrong option."),
    ("report", "show clones, cycles and layer rules without a comparison", verbs::report::USAGE),
    ("bug-report", "make a report about a wrong finding; sends nothing", verbs::bug_report::USAGE),
    ("facts", "print what the scanners found", "\
goodfence facts --jsonl [--root DIR] [--tree REV | --check [--target REF]] [--no-cache]
                [--output FILE] [--compare FILE [--ignore-python-version]]
  --compare FILE  say whether an earlier output is the same; prints no lines
  Exit code: 0 done or the same, 1 not the same, 2 cannot decide."),
    ("migrate", "change the policy to version 2, which stores no numbers", verbs::migrate::USAGE),
    ("impact", "show what the checks found on this machine and how it ended", "\
goodfence impact [--root DIR] [--all] [--json]
  How many findings were repaired, for this repository or with --all for every one.
goodfence impact --enable-local | --disable-local | --reset-local
  Off until a person turns it on in a terminal. Nothing is sent."),
    ("cpp-import", "propose C and C++ search folders for the policy from a compilation database", verbs::cpp_import::USAGE),
    ("unity-import", "propose the rules that keep editor and test code out of a Unity game", verbs::unity_import::USAGE),
    ("upgrade", "say how to update this installation", "\
goodfence upgrade
  Downloads nothing."),
    ("review", "collect a change in a folder for a reviewer; sends nothing", verbs::review::USAGE),
    ("allowlist-hash", "name a text that looks like a secret for the review allowlist", verbs::allowlist_hash::USAGE),
    ("skills", "install the instructions for agents", "\
goodfence skills install [--dry-run] [--source DIR]
  Linux and macOS: links to one copy, and a hint in CLAUDE.md, AGENTS.md and
  GEMINI.md. Windows: a copy for each agent, without the hint and --source."),
];

fn help(command: Option<&str>) -> String {
    if let Some((_, _, usage)) = COMMANDS.iter().find(|(name, ..)| Some(*name) == command) {
        return format!("goodfence {VERSION}\n\n{usage}");
    }
    let rows: String = COMMANDS.iter().map(|(name, what, _)| format!("  {name:<15} {what}\n")).collect();
    format!(
        "goodfence {VERSION} (native)\n\nA new repository: goodfence init, then goodfence setup\n\n{rows}\n\
goodfence COMMAND --help shows the options of one command.\n\n\
Gone are rekey, waive, variant and policy: each says what to do instead.\n\
Differences: docs/HOOKS.md"
    )
}

pub(crate) fn cache_veto() -> bool {
    std::env::var_os("CI").is_some_and(|v| !v.is_empty())
        || std::env::var_os("GOODFENCE_NO_CACHE").is_some_and(|v| v == "1")
}

/// The whole program. A host that does not read stderr must not hold it, so this uses no `eprintln!`.
pub fn run(args: impl Iterator<Item = OsString>) -> i32 {
    match args.map(OsString::into_string).collect::<Result<Vec<_>, _>>() {
        Ok(args) => {
            verbs::bug_report::crash::keep_the_next(args.first().cloned());
            dispatch(&args)
        }
        Err(_) => {
            stop::adapter::diagnostic("goodfence: arguments must be UTF-8");
            2
        }
    }
}

pub fn dispatch(args: &[String]) -> i32 {
    crate::sys::proc::keep_exit_codes();
    // The Stop hook answers a signal itself.
    if !matches!(args, [hook, stop, ..] if hook == "hook" && stop == "stop") {
        crate::sys::proc::end_children_too();
    }
    let is_help = |arg: &String| arg == "--help" || arg == "-h";
    let command = args.first().map(String::as_str).filter(|name| COMMANDS.iter().any(|(known, ..)| known == name));
    let asks = |name: &str| {
        // Hook installers probe `hook NAME --help`: it must fail, so that an unknown NAME never looks supported.
        if name == "hook" { args.get(1).is_some_and(is_help) } else { args[1..].iter().any(is_help) }
    };
    if args.first().is_none_or(is_help) || command.is_some_and(asks) {
        return check::render::help(&help(command));
    }
    if args[0] == "--version" || args[0] == "-V" {
        return render::print_or("--version", format!("goodfence {VERSION}\n").as_bytes(), 0);
    }
    if args[0] == "hook" && args.get(1).is_some_and(|sub| sub == "pre-push") {
        return dispatch_pre_push(&args[2..], Instant::now() + Duration::from_secs(120));
    }
    if args[0] == "impact" {
        let run = if impact::cli::is_admin(&args[1..]) { impact::cli::run } else { verbs::impact::run };
        return run(&args[1..]);
    }
    if args[0] == "upgrade" {
        return crate::upgrade::run(&args[1..], VERSION);
    }
    if args[0] == "setup" {
        return crate::setup::run_setup(&args[1..]);
    }
    if args[0] == "doctor"
        && matches!(
            args.get(1..).map(|rest| rest.iter().map(String::as_str).collect::<Vec<_>>()),
            Some(ref r) if r.as_slice() == ["--install"] || r.as_slice() == ["--install", "--json"] || r.as_slice() == ["--json", "--install"]
        )
    {
        return crate::setup::run_doctor_install(&args[1..]);
    }
    if let Some((_, run)) = VERBS.iter().find(|(name, _)| *name == args[0]) {
        return run(&args[1..]);
    }
    if args[0] == "init" {
        return verbs::init::run(&args[1..]);
    }
    if args[0] == "lease-check" {
        return crate::lease::cli::run(&args[1..], cache_veto());
    }
    if matches!(args[0].as_str(), "check" | "facts" | "hook") {
        let result = if args[0] == "hook" {
            dispatch_hook(&args[1..])
        } else if args[0] == "facts" {
            verbs::facts::run(args, cache_veto())
        } else {
            check::dispatch_with_cache_policy(args, args[0] == "check" && cache_veto())
        };
        return result.unwrap_or_else(|err| {
            let message = format!("goodfence {}: {}", args[0], stop::safe_display_text(&err.to_string()));
            if args[0] == "hook" {
                stop::adapter::diagnostic(&message);
            } else {
                eprintln!("{message}");
            }
            2
        });
    }
    if args[0] == "skills" {
        return crate::skills::run(&args[1..]).unwrap_or_else(|| {
            eprintln!("goodfence skills: there is only `goodfence skills install`; see `goodfence skills --help`");
            2
        });
    }
    verbs::unsupported(&args[0])
}

fn dispatch_hook(args: &[String]) -> FenceResult<i32> {
    let mut it = args.iter().map(String::as_str);
    let command = it
        .next()
        .ok_or_else(|| invalid("expected stop, stop-config, or test"))?;
    if command == "test" {
        return crate::setup::run_hook_test(&args[1..]);
    }
    if !matches!(command, "stop" | "stop-config") {
        return Err(invalid("expected stop, stop-config, or test"));
    }
    let mut no_cache = cache_veto();
    let mut aliases = Vec::new();
    let mut shell = None;
    let mut opts = stop::StopArgs {
        root: ".".into(),
        host: None,
        deadline_ms: 0,
    };
    while let Some(flag) = it.next() {
        if command == "stop" && flag == "--no-cache" {
            no_cache = true;
            continue;
        }
        if command == "stop" && flag.contains('=') {
            aliases.push(flag);
            continue;
        }
        let known = match command {
            "stop" => matches!(flag, "--host" | "--root" | "--repo" | "--timeout" | "--deadline-ms"),
            _ => matches!(flag, "--host" | "--shell"),
        };
        if !known {
            return Err(invalid(format!("unsupported hook argument {flag}; see `goodfence hook --help`")));
        }
        let value = it
            .next()
            .ok_or_else(|| invalid(format!("missing value for {flag}")))?;
        if value.is_empty() || value.starts_with("--") {
            return Err(invalid(format!("missing value for {flag}")));
        }
        match flag {
            "--shell" => shell = Some(value),
            "--host" => {
                opts.host = Some(if command == "stop" {
                    stop::adapter::validate_transport_host(value)?.into()
                } else {
                    stop::adapter::validate_config_host(value)?.into()
                });
            }
            _ => aliases.extend([flag, value]),
        }
    }
    match command {
        "stop" => {
            let parsed = verbs::stop_aliases::parse_stop_aliases(aliases.into_iter())
                .map_err(|err| invalid(err.to_string()))?;
            if let Some(root) = parsed.root {
                opts.root = root;
            }
            opts.deadline_ms = parsed.deadline_ms.unwrap_or_default();
            stop::install_last_word(&opts);
            stop::run_hook_stop_from_cli(&opts, parsed.root_explicit, no_cache)
        }
        "stop-config" => {
            let host = opts
                .host
                .as_deref()
                .ok_or_else(|| invalid("missing --host"))?;
            let text = match shell {
                Some(shell) => stop::adapter::stop_config_for_exe_with_shell(
                    host,
                    &crate::supervisor::verified_current_exe()?,
                    Some(shell),
                )?,
                None => stop::stop_config(host)?,
            };
            render::print(format!("{text}\n").as_bytes())?;
            Ok(0)
        }
        _ => Err(invalid("expected stop, stop-config, or test")),
    }
}

/// What the local history keeps of a push. It is judged as one commit, whatever the folder holds.
fn seen_by_push(job: &Evaluation, outcome: &Outcome) -> Run {
    // A merge is judged with its result, but a file was taken back if it is as where the branch began.
    let base = match &job.candidate { Candidate::ProspectiveMerge { bases, .. } => bases.first(), _ => None };
    Run {
        seen: if job.to_target { Seen::Target } else { Seen::Push },
        commit: job.candidate.commit().to_string(),
        base: Some(base.unwrap_or(&job.base).to_string()),
        complete: !outcome.policy_digest.is_empty(),
        found: Found::all(outcome),
    }
}

/// A push says little, but a test that is gone is not to go unseen.
const REMOVED_TEST: &str = "goodfence-test-removed";
const SHOWN_TESTS: usize = 10;

fn evaluate_push(args: &[String], read: &mut Option<Vec<u8>>, deadline: Instant) -> FenceResult<i32> {
    let Some(push) = prepush::prepare(args, read, deadline)? else {
        return Ok(0);
    };
    if let Some(earlier) = stop::release::pending(None, push.admin.root.path()) {
        render::tell(&format!("goodfence pre-push: {}; run `goodfence check`", stop::safe_display_text(&earlier.line())));
    }
    let mut code = 0;
    let mut seen = Vec::new();
    let mut used = Vec::new();
    if let Some(job) = push.jobs.first()
        && let Some(line) = check::target::told(&push.admin, &push.db, job.candidate.commit(), Some(job.base))?
    {
        render::tell(&stop::safe_display_text(&format!("goodfence pre-push: {line}")));
    }
    for job in &push.jobs {
        let result = check::commit::evaluate_commit(&push.admin, &push.db, job, deadline)?;
        used.push((job, result.waived.clone()));
        if !result.ok {
            code = 1;
            let rules: std::collections::BTreeSet<_> = result.findings.iter()
                .filter(|f| f.hard()).map(|f| f.rule.as_str()).collect();
            render::tell(&format!("goodfence pre-push: rc=1 ({} refs) {}", job.refs.len(),
                rules.into_iter().collect::<Vec<_>>().join(" ")));
        }
        let told = [prepush::history::EARLIER, law::judge::NO_WAY_AROUND, law::judge::NOTHING_FETCHED, law::judge::CI_DECIDES, law::judge::OWNER_REVIEW, law::states::FIRST_PUSH, check::commit::BESIDE_MOVE];
        for notice in result.notices.iter().filter(|n| n.ends_with(law::states::AHEAD) || told.iter().any(|start| n.starts_with(start))) {
            render::tell(&stop::safe_display_text(notice));
        }
        for gap in result.findings.iter().filter(|f| f.rule == crate::authority::UNREADABLE) {
            let what = if crate::custody::paths::is_only_a_name(&gap.detail) { "" } else { "NOT checked: " };
            render::tell(&format!("goodfence pre-push: {what}{}: {}", stop::safe_display_text(&gap.file), stop::safe_display_text(&gap.detail)));
        }
        let removed: Vec<_> = result.findings.iter().filter(|f| !f.hard() && f.rule == REMOVED_TEST).collect();
        for f in removed.iter().take(SHOWN_TESTS) {
            render::tell(&format!("WARN {REMOVED_TEST} {}:{} {}", stop::safe_display_text(&f.file), f.line, stop::safe_display_text(&f.symbol)));
        }
        if removed.len() > SHOWN_TESTS {
            render::tell(&format!("{} more removed tests; `goodfence check` names them", removed.len() - SHOWN_TESTS));
        }
        seen.push(seen_by_push(job, &result));
    }
    prepush::remaining(deadline)?;
    // Only now, because a push whose repository changed while it was read is judged once more.
    for run in seen {
        impact::observe(push.admin.root.path(), run, deadline);
    }
    // A push that is refused uses nothing, and neither does a question.
    for (job, waived) in used.iter().filter(|_| code == 0 && !push.only_asks) {
        law::states::note_use(&push.admin, &push.db, job.base, job.candidate.commit(), waived, usize::MAX)?;
    }
    Ok(code)
}

/// The clock also bounds a stalled stdin or a long scanner invocation.
/// No child processes survive a timeout, and the only write is that of the local counts.
pub(crate) fn dispatch_pre_push(args: &[String], deadline: Instant) -> i32 {
    let (send, recv) = std::sync::mpsc::channel();
    let args = args.to_owned();
    std::thread::spawn(move || {
        let mut read = None;
        let _ = send.send(prepush::once_settled(|| evaluate_push(&args, &mut read, deadline)));
    });
    let reason = match recv.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(rc)) if Instant::now() < deadline => return rc,
        Ok(Err(e)) if matches!(e.code, "goodfence-pre-push" | crate::git::OBJECT_MISSING | crate::authority::NEWER) => stop::safe_display_text(&e.message),
        _ if Instant::now() >= deadline => "deadline exceeded".into(),
        Ok(Err(e)) if e.kind == ErrorKind::ConcurrentChurn && e.code != crate::types::NO_ACCESS => "the repository changed while it was read; push again".into(),
        Ok(Err(e)) => stop::safe_display_text(&e.to_string()),
        _ => "internal error; run `goodfence check --ci --target <branch>` to see more".into(),
    };
    render::tell(&format!("goodfence pre-push: rc=2 {reason}"));
    2
}
