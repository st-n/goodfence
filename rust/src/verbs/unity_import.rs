//! `goodfence unity-import`: proposes `[layers.csharp]` and the rules that keep tools and tests out of a Unity game.
use super::{
    cpp_import::tables,
    import_session::{self, Answer, Purpose, Session, refused},
};
use crate::{
    authority::layers::{Layers, csharp::{is_managed, managed_rules}},
    graph::{Reference, Role},
    resolvers::{ctx::{Ctx, UnityIndex}, unity},
    stop::safe_display_text,
    types::FenceResult,
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

pub const USAGE: &str = "\
goodfence unity-import [--root DIR] [--write | --verify]
  Read the assemblies and packages of a Unity project, and print the tables for
  the policy that keep code of the editor and of tests out of the game. It does
  not start Unity and reads no script.
  --write    append the tables to .goodfence/config.toml; needs a person at a terminal
  --verify   check that the policy of the last commit has them
  Exit code: 0 complete, 1 a person has to look, 2 cannot decide.";

const SETTINGS: &str = "[layers.csharp]\nunity = true";
/// Rules that a policy can have.
const MOST_RULES: usize = 256;
/// Lines of one kind. A project can have thousands of them, and the counts say how many there are.
const EXAMPLES: usize = 8;

fn parse(args: &[String]) -> FenceResult<(PathBuf, Purpose)> {
    let (mut root, mut purpose) = (PathBuf::from("."), Purpose::Propose);
    let mut args = crate::check::split_options(args);
    while let Some(arg) = args.next() {
        match arg {
            "--write" => purpose = purpose.and(Purpose::Write)?,
            "--verify" => purpose = purpose.and(Purpose::Verify)?,
            "--root" => {
                let value = args.next().filter(|value| !value.is_empty() && !value.starts_with("--"));
                root = value.ok_or_else(|| refused("--root: the value is missing"))?.into();
            }
            _ => return Err(refused("unknown option; see `goodfence unity-import --help`")),
        }
    }
    Ok((root, purpose))
}

fn index(session: &Session) -> FenceResult<UnityIndex> {
    // The reader reports a broken file once for each rule, so it gets the rules that are proposed.
    let cfg = Layers { forbid: managed_rules().into(), ..session.config.layers().clone() };
    let ctx = Ctx {
        files: &[],
        cfg: &cfg,
        listing: &session.listing,
        read: &*session.read,
        includes: &|path| session.config.includes(path),
        unity: None,
    };
    let mut errors = BTreeSet::new();
    unity::index(&ctx, &mut errors)?.ok_or_else(|| {
        let reason = errors.first().map(|error| format!("{}: {} {}", error.path, error.cause, error.detail));
        refused(short(reason.as_deref().unwrap_or("the project cannot be read").trim_end()))
    })
}

/// Names come from the project, and they can be long and hold signs that move the cursor.
fn short(text: &str) -> String {
    safe_display_text(&text.chars().take(512).collect::<String>())
}

/// Counts and examples, and what a person has to know about scripts whose role is not certain.
fn describe(index: &UnityIndex) -> Vec<String> {
    let is_script = |path: &str| path.to_lowercase().ends_with(".cs");
    let scripts = index.owners.keys().filter(|path| is_script(path)).count();
    let mut lines = vec![format!("assemblies={} scripts={scripts} references={}", index.names.len(), index.refs.len())];
    for role in [Role::Runtime, Role::Editor, Role::Tests, Role::Default] {
        let source = index.roles.values().filter(|roles| roles.source.contains(&role)).count();
        let destination = index.roles.values().filter(|roles| roles.destination.contains(&role)).count();
        lines.push(format!("{} source={source} destination={destination}", role.name()));
    }

    let unresolved: Vec<&Reference> = index.refs.iter().filter(|found| found.paths.is_empty() && found.externals.is_empty()).collect();
    lines.extend(unresolved.iter().take(EXAMPLES).map(|found| short(&format!("unresolved external {}:{} {}", found.source, found.site.0, found.operand))));
    lines.push(format!("unresolved={} notices={}", unresolved.len(), index.notices.len()));
    lines.extend(index.notices.iter().take(EXAMPLES).map(|notice| short(notice)));

    let is_outside = |found: &&Reference| found.source.ends_with(".asmref") && !found.externals.is_empty();
    lines.extend(index.refs.iter().filter(is_outside).take(EXAMPLES).map(|found| {
        short(&format!("{} joins {}, which is not in the repository: its scripts count as runtime code", found.source, found.operand))
    }));
    let is_both = |role| [Role::Runtime, Role::Editor].iter().all(|one| index.roles[role].source.contains(one));
    let mut both = index.roles.keys().filter(|path| is_script(path) && is_both(path.as_str()));
    if let Some(first) = both.next() {
        let count = 1 + both.count();
        lines.push(short(&format!("scripts that count as runtime and as editor code, because it depends on the version of Unity or on a package: {count}, such as {first}")));
    }
    lines
}

/// What the policy of the last commit has to say differently.
fn differences(session: &Session) -> impl Iterator<Item = &'static str> {
    let has_unity = session.config.layers().csharp.as_ref().is_some_and(|csharp| csharp.unity);
    // A policy with a part of the rules is not valid, so one of them stands for all.
    let has_rules = has_unity && session.config.rules().iter().any(is_managed);
    [(has_unity, "Unity disabled"), (has_rules, "managed rules")].into_iter().filter_map(|(is_there, name)| (!is_there).then_some(name))
}

/// The config with the tables that it does not have yet, or why a person has to change it.
fn merge(session: &Session) -> Result<String, String> {
    let csharp = session.config.layers().csharp.as_ref();
    let has_unity = csharp.is_some_and(|csharp| csharp.unity);
    let rules = session.config.rules();
    let has_managed = rules.iter().any(is_managed);
    if !session.config.languages().contains("csharp") {
        return Err("C# disabled: add \"csharp\" to `languages`".into());
    }
    if has_unity && has_managed {
        return Ok(session.texts.get(crate::authority::FILES[0]).cloned().unwrap_or_default());
    }
    if has_managed {
        return Err("conflicting unity- rule: rename your own rules, that name is for the rules of this command".into());
    }
    if csharp.is_some() && !has_unity {
        return Err("manual replacement of [layers.csharp] required: write `unity = true` in it".into());
    }
    if rules.len() + managed_rules().len() > MOST_RULES {
        return Err(format!("policy-limit: at most {MOST_RULES} rules are possible"));
    }
    session.appended(&missing(session)).map(|(text, _)| text).map_err(|e| e.message)
}

/// The tables that the policy does not have. TOML refuses a file that has one of them twice.
fn missing(session: &Session) -> String {
    let csharp = session.config.layers().csharp.as_ref();
    let has_rules = csharp.is_some_and(|csharp| csharp.unity) && session.config.rules().iter().any(is_managed);
    let settings = csharp.is_none().then(|| SETTINGS.to_owned());
    settings.into_iter().chain((!has_rules).then(|| tables::rules(&managed_rules()))).collect::<Vec<_>>().join("\n\n")
}

/// `last` runs directly before the end, or before the policy is written.
pub(crate) fn execute(root: &Path, purpose: Purpose, last: impl FnOnce()) -> FenceResult<Answer> {
    let session = import_session::open(root, "csharp", purpose)?;
    let mut lines = describe(&index(&session)?);
    let mut review = session.drift.clone();
    let mut config = String::new();
    if purpose == Purpose::Verify {
        review.extend(differences(&session).map(str::to_owned));
    } else {
        match merge(&session) {
            Ok(merged) => config = merged,
            Err(reason) => _ = review.insert(reason),
        }
    }
    last();
    if purpose == Purpose::Write && review.is_empty() {
        return session.close_with(&config, lines, || Ok(()));
    }
    let tables = missing(&session);
    let is_there = purpose == Purpose::Propose && tables.is_empty();
    if is_there {
        lines.push("The policy has these rules already. There is nothing to add.".into());
    }
    let mut answer = session.close(lines, &review, &tables)?;
    if is_there {
        answer.tables.clear();
    }
    Ok(answer)
}

pub fn run(args: &[String]) -> i32 {
    let answer = parse(args).and_then(|(root, purpose)| {
        purpose.needs_a_person("unity-import")?;
        execute(&root, purpose, || ())
    });
    import_session::finish("unity-import", answer)
}

#[cfg(test)]
mod tests;
