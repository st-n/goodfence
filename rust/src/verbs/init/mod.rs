#![forbid(unsafe_code)]
//! `goodfence init`: the first policy of a repository. It creates files and never replaces one, so nobody can
//! weaken a policy with it. There is no `--force`, because whoever answers cannot be told from an agent here.

pub(super) mod files;
mod publish;
pub(super) mod repo;
mod report;
mod workflow;

use crate::{
    authority::FILES,
    check::{fresh, target::refuse_several},
    custody::home::{Use, bind},
    git::admin::{Ancestry, Owner},
    git,
    graph::invalid,
    hostcfg::read_project_file_strict,
    law,
    stop::{authority::NO_FOLDER, safe_display_text},
    types::{ErrorKind, FenceResult},
    verbs::{attach::{checkout::Checkout, made}, migrate},
};
use repo::Repo;
use report::Report;
use std::{
    ops::RangeInclusive,
    path::{Path, PathBuf},
};

pub(crate) const USAGE: &str = "\
goodfence init [--target BRANCH] [--fail-lines N] [--local] [--root DIR] [--apply]
goodfence init --workflow [--root DIR] [--apply]
  The first step in a repository. Creates the folder .goodfence/ with the rules.
  This is the policy. It stores no numbers: later changes may not make the
  project worse than it is on the protected branch (copied code, import circles,
  muted lint warnings, tests).
  Without --apply it only shows what it would do and writes nothing.
  --target BRANCH   the branch that others merge into (found if you leave it out)
  --fail-lines N    lines from which a new file is too long (1200 to 100000,
                    standard 2500); older files may stay, but not grow
  --local           a policy for this clone alone: Git leaves it out, nobody else
                    gets it, and it holds once the owner ran `goodfence accept`
  --workflow        instead of the policy, two files in .github/workflows/: GitHub
                    checks each pull request, and owners approve findings in
                    comments there
  It never changes a file that exists. Exit code: 0 done, 2 refused.";

/// A limit under the warning makes no sense, and one that no file reaches switches the rule off.
const FAIL_LINES: RangeInclusive<u32> = files::WARN_LINES..=100_000;

struct Args {
    root: PathBuf,
    target: Option<String>,
    fail_lines: Option<u32>,
    local: bool,
    apply: bool,
    workflow: bool,
}

fn parse(argv: &[String]) -> FenceResult<Args> {
    let mut args = Args { root: ".".into(), target: None, fail_lines: None, local: false, apply: false, workflow: false };
    let mut it = crate::check::split_options(argv);
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next().filter(|s| !s.is_empty() && !s.starts_with("--")).ok_or_else(|| invalid(format!("missing value for {flag}")))
        };
        match flag {
            "--root" => args.root = value()?.into(),
            "--target" => args.target = Some(value()?.into()),
            "--fail-lines" => {
                let lines = value()?.parse().ok().filter(|n| FAIL_LINES.contains(n));
                args.fail_lines = Some(lines.ok_or_else(|| {
                    invalid(format!("--fail-lines needs a number from {} to {}", FAIL_LINES.start(), FAIL_LINES.end()))
                })?);
            }
            "--apply" => args.apply = true,
            "--workflow" => args.workflow = true,
            "--local" => args.local = true,
            "--force" => {
                return Err(invalid(
                    "init never replaces a policy; to change one, the owner edits .goodfence/ in a pull request of its own",
                ));
            }
            _ => return Err(invalid(format!("unknown option {flag}; see `goodfence init --help`"))),
        }
    }
    if args.workflow && (args.target.is_some() || args.fail_lines.is_some()) {
        return Err(invalid("--workflow writes no policy, so --target and --fail-lines do not go with it"));
    }
    if args.workflow && args.local {
        return Err(invalid("--workflow is for GitHub, which never gets a policy of this clone alone; leave --workflow or --local out"));
    }
    Ok(args)
}

fn is_large(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|meta| meta.is_file() && meta.len() > git::MAX as u64)
}

/// Up to `max` names on lines of their own.
fn names<'a>(items: impl ExactSizeIterator<Item = &'a str>, max: usize) -> String {
    let more = items.len().saturating_sub(max);
    let mut out: String = items.take(max).map(|s| format!("\n      {}", safe_display_text(s))).collect();
    if more > 0 {
        out += &format!("\n      and {more} more");
    }
    out
}

fn refuse_local(repo: &Repo, local: bool) -> FenceResult<()> {
    match repo.local_policy(local)? {
        None => Ok(()),
        Some(what) if local => Err(invalid(format!("{what} already, and init never makes a second one; `goodfence detach` ends it"))),
        Some(what) => Err(invalid(format!("{what}; the owner removes it before a policy for everybody can begin"))),
    }
}

fn refuse_existing(repo: &Repo, target: &repo::Target, local: bool) -> FenceResult<()> {
    if std::fs::symlink_metadata(repo.root.join(".goodfence")).is_ok_and(|meta| !meta.is_dir()) {
        return Err(invalid(NO_FOLDER));
    }
    if let Some(found) = repo.existing_policy(target)? {
        let place = &found.place;
        return Err(invalid(if found.in_force && !found.here && repo.contains(target)? {
            format!("there is a policy already, in {place}, and it is in force. Bring it back here: git checkout {} -- .goodfence", target.name)
        } else if found.in_force && !found.here {
            format!("there is a policy already, in {place}, and it is in force. Get it: git merge {}", target.name)
        } else if found.in_force {
            format!("there is a policy already, in {place}, and it is in force; run `goodfence check`")
        } else if found.here {
            format!("there is a policy already, in {place}. It is in force once this branch is merged into `{}`", target.name)
        } else {
            format!(
                "there is a policy already, in {place}. init never makes a second one: merge that branch, \
                 or delete it if it was only a trial"
            )
        }));
    }
    if let Some(way_back) = repo.lost_policy(target)? {
        return Err(invalid(way_back));
    }
    refuse_local(repo, local)?;
    // `init` made such settings only together with numbers, and nobody makes numbers any more.
    if let Some((settings, _)) = read_project_file_strict(&repo.root, FILES[0])?
        && !law::takes(&[(FILES[0].to_owned(), settings.clone())].into())
    {
        migrate::is_version_1(&String::from_utf8_lossy(&settings), repo.has(FILES[1])?)?;
        return Err(invalid(format!(
            "{} exists already, with settings of version 1. `goodfence migrate --write` keeps them and makes them a policy; \
             then commit it. Or delete the folder .goodfence/ to begin again",
            FILES[0]
        )));
    }
    for path in [FILES[1], FILES[0]] {
        if repo.has(path)? {
            return Err(invalid(format!(
                "{path} exists already, and init never replaces it. Commit it if it is the policy that you want, or delete the folder .goodfence/ to begin again"
            )));
        }
    }
    if local && repo.stays_seen()? {
        return Err(invalid("a line with `!` in .gitignore brings .goodfence/ back to Git, so this policy would not stay in this clone; delete that line and run the same command again"));
    }
    if !local && let Some((path, rule)) = repo.ignored()? {
        return Err(invalid(format!(
            "{rule} tells Git to leave out {path}, so everybody else would get an incomplete policy. {}, commit that and run init again",
            if rule == ".goodfence/.gitignore" {
                "Delete that file"
            } else {
                "Write the two lines `!/.goodfence/` and `!/.goodfence/*` at the end of .gitignore in the top folder"
            }
        )));
    }
    Ok(())
}

fn execute(argv: &[String]) -> FenceResult<String> {
    let args = parse(argv)?;
    if args.workflow {
        return workflow::execute(&args.root, args.apply, argv);
    }
    let repo = Repo::open(&args.root)?;
    bind(&repo.root.join(FILES[0]), Use::Project, "the policy of this project")?;
    // A policy for this clone alone is judged against the branch that it names.
    let one_server = if args.local { Ok(()) } else { refuse_several(&repo.admin, &repo.database) };
    // Nobody can name the branch while a policy of this clone waits for its owner. Then that policy is the answer.
    let target = one_server.and_then(|()| repo.target(args.target.as_deref()));
    let target = target.or_else(|err| refuse_local(&repo, args.local).and(Err(err)))?;
    let server = repo.target(None).ok().filter(|t| t.remote_branch().is_some()).map(|t| t.name);
    refuse_existing(&repo, &target, args.local)?;
    if Ancestry::new(&repo.database, target.tip).bases(repo.head)?.is_empty() {
        return Err(invalid(format!("this branch and `{0}` have no commit in common, so no policy fits both. Begin a branch there: git switch -c add-goodfence {0}", target.name)));
    }
    if !repo.contains(&target)? {
        return Err(invalid(format!(
            "`{0}` has commits that are not here, so the policy would not fit them; run `git merge {0}` first",
            target.name
        )));
    }
    let fail_lines = args.fail_lines.unwrap_or(files::FAIL_LINES);
    let config = files::config(&target.name, fail_lines, args.local);
    let left_out = law::config(&[(FILES[0].to_owned(), config.clone().into_bytes())].into())?;
    let includes = |path: &str| left_out.as_ref().is_none_or(|config| config.includes(path));
    let commit = fresh::commit(&repo.root, &includes, "init").map_err(|e| match e.kind {
        ErrorKind::ConcurrentChurn if e.code != crate::types::NO_ACCESS => invalid("the repository changed while it was read; run the same command again"),
        _ => e,
    })?;
    let open: Vec<&str> = commit.changed.iter().map(String::as_str).filter(|p| !repo::is_policy_file(p) && !publish::is_aside(p)).collect();
    if !open.is_empty() {
        let large: Vec<&str> = open.iter().copied().filter(|path| is_large(&repo.root.join(path))).collect();
        // `git status` and a plain `git add` keep what Git has noted if only a part of a second is different.
        // Windows also notes when a date was put back, and no `git add` changes that note: the file needs a date of now.
        // That date must not be before the note, which comes a moment later, but before Git notes the file again.
        let way_out = if cfg!(windows) {
            "A file over 64 MiB is not read, so a copy or an older date counts as a change. If Git shows none, run these \
             two for each of them, and then init again:\n\
             powershell -NoProfile -Command \"(Get-Item -Force -LiteralPath '<file>').LastWriteTime = (Get-Date).AddSeconds(1); Start-Sleep 2\"\n\
             git add --renormalize <file>\n\
             The files:"
        } else {
            "A file over 64 MiB is not read, so a copy or a new date counts as a change. If Git shows none, \
             run `git add --renormalize <file>` for these, and then init again:"
        };
        return Err(invalid(format!(
            "there are changes that are not committed. The policy describes the last commit, so commit them first:{}{}",
            names(open.iter().copied(), 20),
            if large.is_empty() { String::new() } else { format!("\n{way_out}{}", names(large.into_iter(), 20)) }
        )));
    }

    let measured = fresh::measure(commit, &repo.database, (target.tip, repo.head), &config, files::ATTRIBUTES)?;

    // The rules go last: without them there is no policy, so a run that was interrupted can be repeated.
    let mut create = vec![(FILES[0], config.as_bytes())];
    let (rel, text) = files::ATTRIBUTES;
    match read_project_file_strict(&repo.root, rel)? {
        // It is for Git, which leaves this folder out.
        _ if args.local => {}
        Some((old, _)) if old == text.as_bytes() => {}
        Some(_) => return Err(invalid(format!("{rel} exists already with other content; move it away first"))),
        None => create.insert(0, (rel, text.as_bytes())),
    }
    if args.apply {
        // First, so that no `git add` in between takes the policy along.
        if args.local {
            let clone = Checkout::open(&repo.root, Owner::Own)?.ok_or_else(|| invalid("the repository is gone; run the same command again"))?;
            made::keep_out(&clone, config.as_bytes(), true)?;
        }
        publish::publish(&repo.root, &create).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::DirectoryNotEmpty | std::io::ErrorKind::NotADirectory => {
                invalid("somebody else created .goodfence/ in this moment; nothing of theirs was replaced. Look at it, then run the same command again")
            }
            _ => invalid(format!("cannot write the whole policy ({e}). Run the same command again, it adds what is missing")),
        })?;
    }
    Ok(Report {
        repo: &repo,
        target: &target,
        server,
        measured: &measured,
        fail_lines,
        created: create.iter().map(|&(rel, _)| rel).collect(),
        elsewhere: std::env::current_dir().ok().and_then(|d| d.canonicalize().ok()) != repo.root.canonicalize().ok(),
        leftovers: publish::leftovers(&repo.root),
        argv,
        local: args.local,
        applied: args.apply,
        windows: cfg!(windows),
    }
    .render())
}

pub(crate) fn run(argv: &[String]) -> i32 {
    match execute(argv) {
        Ok(text) => crate::check::render::end("init", crate::check::render::print(text.as_bytes()), argv.iter().any(|arg| arg == "--apply"), 0),
        Err(e) => {
            // The message is built here and quotes repository names only through `names`.
            let shown: Vec<String> = e.message.split('\n').map(safe_display_text).collect();
            eprintln!("goodfence init: {}", shown.join("\n"));
            2
        }
    }
}
