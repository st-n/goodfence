//! `goodfence attach`: makes a clone one that goodfence checks. It notes the target in the Git folder and installs the hook
//! that checks each push. A repository without a policy gets its first one.

pub(crate) mod checkout;
pub(crate) mod hook;
pub(crate) mod made;

use crate::{
    authority::{FILES, Policy, local::{LocalMismatch, Own, PIN_FILE, Worktree}},
    check::{split_options, target::refuse_several},
    git::{self, admin::Owner, belonging::MARKER_REL},
    graph::invalid,
    law,
    resolvers::Sources,
    skills::NEXT_STEPS,
    stop::safe_display_text,
    types::FenceResult,
    verbs::init::files,
};
use checkout::{Checkout, Target, is_policy, rewrite};
use made::{FOLDER, keep_out};
use std::path::PathBuf;

pub(crate) const USAGE: &str = "\
goodfence attach [REPO] [--target REF] [--mode local|team] [--pre-push]
  Let goodfence check this clone. With a policy in the repository it only joins:
  it notes the target in the Git folder. Without one it creates the first policy.
  --target REF   the branch that others merge into (from the policy or the
                 server if you leave it out)
  --mode local   a policy for this clone alone, which Git ignores (standard); it
                 holds once you accepted it with `goodfence accept`
  --mode team    a policy for everybody, as `goodfence init --apply` makes it
  --pre-push     install the Git hook that checks each push
  `goodfence detach` takes it back. Exit code: 0 done, 2 refused.";

struct Args {
    repo: PathBuf,
    target: Option<String>,
    mode: String,
    pre_push: bool,
}

fn parse(argv: &[String]) -> FenceResult<Args> {
    let mut args = Args { repo: ".".into(), target: None, mode: "local".into(), pre_push: false };
    let mut repo = None;
    let mut it = split_options(argv);
    while let Some(word) = it.next() {
        let mut value = || it.next().filter(|v| !v.is_empty() && !v.starts_with("--")).ok_or_else(|| invalid(format!("missing value for {word}")));
        match word {
            "--target" => args.target = Some(value()?.into()),
            "--mode" => args.mode = value()?.into(),
            "--pre-push" => args.pre_push = true,
            _ if word.starts_with('-') || repo.is_some() => {
                return Err(invalid(format!("unknown option {word}; see `goodfence attach --help`")));
            }
            _ => repo = Some(PathBuf::from(word)),
        }
    }
    if !matches!(args.mode.as_str(), "local" | "team") {
        return Err(invalid(format!("invalid mode `{}` (expected 'local' or 'team')", args.mode)));
    }
    args.repo = repo.unwrap_or(args.repo);
    Ok(args)
}

/// Every message quotes names of the repository, and one line of a report stays one line.
pub(super) fn shown(text: &str) -> String {
    text.split('\n').map(safe_display_text).collect::<Vec<_>>().join("\n")
}

/// Print what a command did, or why it did nothing. With the text of `result` comes whether anything was changed.
pub(super) fn answer(command: &str, result: FenceResult<(String, bool)>, after: &str) -> i32 {
    match result {
        Ok((text, done)) => {
            let said = crate::check::render::print(format!("{}\n", shown(&text)).as_bytes()).and(crate::check::render::print_beside(after));
            crate::check::render::end(command, said, done, 0)
        }
        Err(e) => {
            eprintln!("ERROR: {}", shown(&e.message));
            2
        }
    }
}

/// Whether `argv` asks what the command does.
pub(super) fn helps(argv: &[String], usage: &str) -> Option<i32> {
    argv.iter().any(|arg| arg == "--help" || arg == "-h").then(|| crate::check::render::help(usage))
}

pub fn run(argv: &[String]) -> i32 {
    if let Some(code) = helps(argv, USAGE) {
        return code;
    }
    answer("attach", parse(argv).and_then(|args| execute(&args)).map(|text| (text, true)), NEXT_STEPS)
}

pub(super) fn open(repo: &std::path::Path) -> FenceResult<Checkout> {
    Checkout::open(repo, Owner::Own)?.ok_or_else(|| invalid(format!("not a git repository: {}", repo.display())))
}

fn execute(args: &Args) -> FenceResult<String> {
    let clone = open(&args.repo)?;
    let _lock = clone.lock()?;
    let top = clone.top.display();
    if clone.is_shallow()? {
        return Err(invalid(format!("shallow clone detected at {top}; fetch full history before attaching")));
    }
    clone.head()?;
    let files = clone.policy()?;
    let own = files.contains_key(FILES[0]).then(|| law::settings(&files)).transpose()?;
    let here = clone.committed(clone.head()?)?;
    let target = match args.target.as_deref() {
        Some(name) => clone.target(Some(name))?,
        None => {
            // Where a commit has the policy, an edit that makes it one of this clone alone chooses no branch before the
            // owner accepted it.
            if here.is_some() && let Some(mine) = Own::read(&clone.admin)? {
                mine.accepted().map_err(invalid)?;
            }
            clone.protected(&files, own.as_ref().and_then(|own| own.target.as_deref()))?
        }
    };
    clone.merge_base(&target)?;
    let shared = here.map_or_else(|| clone.committed(target.tip), |found| Ok(Some(found)))?;
    // An older branch does not have the files yet, but the policy that will judge it says for whom it is.
    let theirs = shared.as_ref().filter(|_| own.is_none()).map(law::settings).transpose()?;
    let mode = own.as_ref().or(theirs.as_ref()).map_or(args.mode.as_str(), |policy| policy.mode.as_str());
    if mode != "local" && [Some(&files), shared.as_ref()].into_iter().flatten().any(law::takes) {
        refuse_several(&clone.admin, &clone.database)?;
    }
    if args.mode == "team" && mode == "local" {
        return Err(invalid("the policy here is for this clone alone (mode = \"local\"), so --mode team does not fit it. Leave --mode out, or run `goodfence detach` first"));
    }
    if shared.is_some() {
        if mode == "local" && is_policy(&files) {
            refuse_unaccepted(&clone, &files)?;
        }
        let hook = finish(&clone, mode, &target.name, args.pre_push)?;
        let deleted = clone.deleted(&files, Some(&target))?.map(|how| format!("\n  policy: {how}")).unwrap_or_default();
        return Ok(format!("goodfence attach: joined existing tracked baseline at {top} (mode={mode}, target={}){hook}{deleted}", target.name));
    }
    // Only this clone has it. A run that wrote it and was cut off, or one that was complete, goes on here.
    let again = is_policy(&files) && match mode {
        "local" => true,
        _ if law::takes(&files) => law::settings(&files).is_ok(),
        _ => Policy::load(&files).is_ok(),
    };
    if again {
        if mode == "local" {
            refuse_unaccepted(&clone, &files)?;
        }
        let hook = finish(&clone, mode, &target.name, args.pre_push)?;
        return Ok(format!("goodfence attach: attached {top} with the policy that is there (mode={mode}, target={}){hook}", target.name));
    }
    if is_policy(&files) {
        return Err(invalid(format!(
            "{} already exists, but is in no commit; attach never replaces it: commit it, or delete it to measure again",
            clone.top.join(if files.contains_key(FILES[1]) { FILES[1] } else { FILES[0] }).display()
        )));
    }
    if mode == "team" {
        let argv = ["--root", &top.to_string(), "--target", target.name.trim_start_matches("refs/remotes/"), "--apply"].map(str::to_owned);
        if super::init::run(&argv) != 0 {
            return Err(invalid("there is no policy yet, and `goodfence init` could not make one (see above); nothing is attached"));
        }
        let hook = finish(&clone, mode, &target.name, args.pre_push)?;
        return Ok(format!("goodfence attach: attached {top} (mode={mode}, target={}){hook}", target.name));
    }
    // The note says that the setup was complete, so somebody took the numbers away afterwards.
    if [PIN_FILE, MARKER_REL].iter().all(|name| git::entry(&clone.admin.git, name).is_ok_and(|entry| entry.is_some())) {
        return Err(invalid(DRIFT));
    }
    if own.is_some() {
        return Err(invalid(OLDER));
    }
    if Own::read(&clone.admin)?.is_some_and(|own| own.accepted().is_ok()) {
        let hook = finish(&clone, mode, &target.name, args.pre_push)?;
        return Ok(format!("goodfence attach: attached {top}; the policy that you accepted for this clone judges here too{hook}"));
    }
    let note = first_policy(&clone, &target)?;
    let hook = finish(&clone, mode, &target.name, args.pre_push)?;
    Ok(format!(
        "goodfence attach: attached {top} (mode={mode}, target={}){note}{hook}\nThe policy holds once you accepted it, and until then every check is red. At a terminal: goodfence accept",
        target.name
    ))
}

/// The note in the Git folder goes last: a run that was interrupted leaves a clone that is not attached.
fn finish(clone: &Checkout, mode: &str, target: &str, pre_push: bool) -> FenceResult<String> {
    let hook = match (pre_push, mode) {
        (false, _) => String::new(),
        // The hook refuses each push of a clone with a policy of version 1, so it would only be in the way.
        (true, "local") if is_older(&clone.policy()?) => "\n  hook: skipped pre-push hook (it checks no push with a policy of version 1 for this clone alone; `goodfence check` and the Stop hook check it)".into(),
        (true, _) => format!("\n  hook: {}", hook::install(clone)?),
    };
    let note = serde_json::json!({ "schema": 1, "mode": mode, "target": target });
    let note = serde_json::to_string_pretty(&note).map_err(|e| invalid(e.to_string()))? + "\n";
    rewrite(&clone.admin.git, MARKER_REL, |_| Some(note.clone().into_bytes()))?;
    // The answer is about what is there now. Other programs do not know the lock.
    let promised = !hook.is_empty() && !hook.starts_with("\n  hook: skipped");
    if promised && !hook::stands(clone)? || git::optional(&clone.admin.git, MARKER_REL, 1 << 16)? != Some(note.into_bytes()) {
        return Err(invalid("somebody took away in this moment what attach had written; run the same command again"));
    }
    Ok(hook)
}

const DRIFT: &str = "local policy pin has drifted: .goodfence/ is not as you accepted it. Undo the change, or run `goodfence detach` and attach again";
const OLDER: &str = "there are settings of version 1 for this clone alone, and nobody accepted them. `goodfence migrate --write` makes version 2 of them and asks you at a terminal";

fn is_older(files: &Sources) -> bool {
    is_policy(files) && !law::takes(files)
}

/// A policy of version 1 that the owner accepted goes on judging. Nothing accepts a new one.
fn refuse_unaccepted(clone: &Checkout, files: &Sources) -> FenceResult<()> {
    if law::takes(files) {
        return Ok(());
    }
    match Worktree::open(&clone.top)?.verified() {
        Ok(_) => Ok(()),
        Err(LocalMismatch::MissingPin) => Err(invalid(OLDER)),
        Err(LocalMismatch::Io(e)) => Err(e),
        Err(LocalMismatch::Drift(_) | LocalMismatch::Malformed(_)) => Err(invalid(DRIFT)),
    }
}

/// Write a policy of version 2 for this clone alone. It holds once the owner accepted it.
fn first_policy(clone: &Checkout, target: &Target) -> FenceResult<String> {
    if target.name.contains(['"', '\\']) || target.name.chars().any(char::is_control) {
        return Err(invalid("the name of the target has a character that the policy cannot hold; name another branch with `--target`"));
    }
    let config = files::config(&target.name, files::FAIL_LINES, true);
    let note = keep_out(clone, config.as_bytes(), !clone.tracks_policy()?)?;
    let folder = clone.admin.root.ensure_profile_dir(FOLDER)?;
    if rewrite(&folder, FILES[0].trim_start_matches(".goodfence/"), |old| old.is_none().then(|| config.into_bytes()))? {
        return Ok(note);
    }
    Err(invalid(format!("somebody else created {} in this moment; look at it, then run the same command again", FILES[0])))
}
