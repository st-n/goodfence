//! `goodfence doctor` for a repository. [`crate::setup`] checks the installation.

use super::attach::{
    checkout::{Checkout, Target, is_policy},
    helps, hook, shown,
};
use crate::{
    authority::{FILES, OLDER_SETTINGS, local::Own},
    check::{self, CheckArgs, split_options, target::{Measure, attached, differs, measure}},
    git::{self, admin::{Admin, ORIGIN_HEAD, Owner}},
    graph::invalid,
    hostcfg::{doubt, existing_home_dir},
    hosts::{self, HOSTS},
    impact::counts::{month_of_unix, month_str},
    jsonsplice::MAX_JSON_BYTES,
    law::{self, approval::Store},
    setup,
    types::{FenceResult, OTHER_OWNER},
};
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const USAGE: &str = "\
goodfence doctor [--repo DIR]
  Check the installation, the policy of a repository, its target and its hook.
goodfence doctor --install [--json]
  Check the program and its files only.
  Exit code: 0 no row says FAIL, 1 one does, 2 cannot decide.";

type Row = (&'static str, String);

/// Fifteen lines fit on a screen.
const ROWS: usize = 15;
/// A name from the repository must not fill the line.
const NAME: usize = 96;

pub fn run(argv: &[String]) -> i32 {
    if let Some(code) = helps(argv, USAGE) {
        return code;
    }
    match parse(argv).and_then(|(repo, install)| {
        let home = existing_home_dir()?;
        let (mut rows, _) = setup::doctor_install_rows_for(home.as_deref(), None)?;
        if !install {
            rows.extend(repository(&repo));
        }
        rows.extend(setup::memory_rows(home.as_deref()));
        Ok(rows)
    }) {
        Ok(mut rows) => {
            let failed = rows.iter().any(|(level, _)| *level == "FAIL");
            // What fails is not cut off.
            rows.sort_by_key(|(level, _)| *level != "FAIL");
            rows.truncate(ROWS);
            let text: String = rows.iter().map(|(level, text)| format!("{level:<4} {}\n", shown(text))).collect();
            crate::check::render::print_or("doctor", text.as_bytes(), i32::from(failed))
        }
        Err(e) => {
            eprintln!("goodfence doctor: {}", shown(&e.message));
            2
        }
    }
}

fn parse(argv: &[String]) -> FenceResult<(PathBuf, bool)> {
    let (mut repo, mut install) = (PathBuf::from("."), false);
    let mut it = split_options(argv);
    while let Some(word) = it.next() {
        match word {
            "--install" => install = true,
            "--repo" => repo = it.next().filter(|v| !v.is_empty() && !v.starts_with("--")).ok_or_else(|| invalid("missing value for --repo"))?.into(),
            "--json" => return Err(invalid("--json is for `goodfence doctor --install --json`")),
            _ => return Err(invalid(format!("unknown option {word}; see `goodfence doctor --help`"))),
        }
    }
    Ok((repo, install))
}

fn repository(repo: &Path) -> Vec<Row> {
    let clone = match Checkout::open(repo, Owner::Trusted) {
        Ok(Some(clone)) => clone,
        Ok(None) => return vec![("WARN", format!("repo: {} is not a git repository", std::path::absolute(repo).unwrap_or(repo.into()).display()))],
        Err(e) => return vec![("FAIL", format!("repo: {}", e.message))],
    };
    let (files, own) = match clone.policy().and_then(|files| law::settings(&files).map(|own| (files, own))) {
        Ok(read) => read,
        Err(e) => return vec![("FAIL", format!("goodfence config: {}", e.message))],
    };
    // A branch from before the policy does not have the files, but the policy of the target judges it.
    let noted = attached(&clone.admin).filter(|_| own.target.is_none());
    let named = own.target.as_deref().or(noted.as_deref());
    let target = clone.protected(&files, named);
    let theirs = noted.as_deref().and_then(|_| clone.committed(target.as_ref().ok()?.tip).ok()?);
    let compared = target.as_ref().map_or(named.unwrap_or("origin/HEAD"), |target| &target.name).trim_start_matches("refs/remotes/");
    let deleted = || clone.deleted(&files, target.as_ref().ok()).ok()?;
    let private = own_policy(&clone).or_else(|| Some(("FAIL", format!("goodfence: {}", deleted()?))));
    // In the checkout of somebody else only `check --ci` works, and what that needs is looked at here.
    let foreign = Admin::open(&clone.top).err().filter(|e| e.code == OTHER_OWNER);
    let refusal = if foreign.is_none() && (is_policy(&files) || private.is_some()) { refusal(&clone.top) } else { None };
    let mut rows = vec![match (private, &refusal) {
        (Some(row @ ("FAIL", _)), _) => row,
        (_, Some(why)) => ("FAIL", format!("goodfence: `goodfence check` refuses here: {why}")),
        (Some(row), None) => row,
        (None, None) if is_policy(&files) => ("OK", format!("goodfence: attached (mode={}, target={compared})", own.mode)),
        (None, None) if theirs.is_some() => ("OK", format!("goodfence: attached; this branch has no policy yet, and that of {compared} judges it")),
        (None, None) => ("WARN", format!("goodfence: unattached ({} absent; run `goodfence attach`)", if files.contains_key(FILES[0]) { FILES[1] } else { FILES[0] })),
    }];
    rows.extend(foreign.map(|e| ("WARN", format!("goodfence: only `check --ci` works here: {}", e.message))));
    if refusal.is_none() && is_policy(&files) && !law::takes(&files) {
        rows.push(("WARN", format!("goodfence: {OLDER_SETTINGS}")));
    }
    let measured = clone.head().and_then(|head| measure(&clone.admin, &clone.database, head).map(|found| (head, found)));
    if let (Ok((head, Measure::Remote { .. })), "team") = (measured, own.mode.as_str()) {
        rows.extend(default_branch(&clone, None).ok().flatten().map(|text| ("WARN", text)));
        rows.extend(differs(&clone.admin, &clone.database, head).ok().flatten().map(|(line, is_name)| {
            if is_name { ("OK", format!("git target: {line} `git remote -v` shows whether a server is missing.")) } else { ("WARN", format!("git target: {line}")) }
        }));
    } else {
        rows.extend(default_branch(&clone, named).ok().flatten().map(|text| ("WARN", text)));
    }
    rows.push(match clone.is_shallow() {
        Ok(false) => match target.and_then(|target| clone.merge_base(&target)) {
            Ok(base) => ("OK", format!("git merge-base: {}", short(&base))),
            Err(e) => ("WARN", format!("git merge-base: {}", e.message)),
        },
        Ok(true) => ("FAIL", "git: shallow clone detected (fetch full history)".into()),
        Err(e) => ("FAIL", e.message),
    });
    // The check has said already what is wrong with the files, and it does not read this one beside a policy without numbers.
    rows.extend(files.get(FILES[3]).filter(|_| refusal.is_none() && !law::takes(&files)).map(|text| waivers(text)));
    rows.extend(Store::open(&clone.admin, false).and_then(|store| store.readable()).err().map(|err| ("WARN", format!("goodfence: no approval counts here: {}", err.message))));
    rows.extend(project_hooks(&clone));
    #[cfg(unix)]
    if let Err(e) = crate::custody::open::Custody::of(crate::custody::open::Role::Stop)
        .hook_groups(&clone.top, &clone.admin.git, &clone.admin.common)
    {
        rows.push(("FAIL", format!("hooks: {}", e.message)));
    }
    rows.push(hook::health(&clone));
    rows
}

/// A project can bring hooks for everybody, in a file of the same name as that of the user. `setup` never writes there.
fn project_hooks(clone: &Checkout) -> Vec<Row> {
    let files = HOSTS.iter().filter(|spec| hosts::supports_config(spec)).map(|spec| (spec, spec.config_rel));
    // Claude Code reads a second one, which only this clone has.
    let files = files.chain(HOSTS.iter().filter(|spec| spec.id == "claude-code").map(|spec| (spec, ".claude/settings.local.json")));
    files.filter_map(|(spec, path)| match git::optional(&clone.admin.root, path, MAX_JSON_BYTES as u64) {
        Err(_) => Some(("WARN", format!("stop-hooks: {path} of this project is a link or cannot be read, so nobody looked for a hook in it"))),
        Ok(raw) => doubt(&raw?, spec, cfg!(windows)).map(|(level, what)| (level, format!(
            "stop-hooks: the entry in {path} of this project {what}, so work may pass unchecked. Put this in its place by hand: goodfence hook stop --host {}", spec.id
        ))),
    }).collect()
}

/// What there is to say about a policy that only this clone has.
fn own_policy(clone: &Checkout) -> Option<Row> {
    let own = match Own::read(&clone.admin) {
        Ok(own) => own?,
        Err(err) => return Some(("FAIL", err.message)),
    };
    Some(match (own.accepted(), own.difference()) {
        (Err(why), _) => ("FAIL", why.into()),
        (_, Some(what)) => ("WARN", what.into()),
        _ => ("OK", "goodfence: the policy that only this clone has is as the owner accepted it".into()),
    })
}

/// Why a check cannot judge anything here. Only the check itself knows all reasons; what it finds is not the matter.
fn refusal(top: &Path) -> Option<String> {
    let args = match check::options::parse(&[]) {
        Ok(usual) => CheckArgs { root: top.to_owned(), ..usual.args },
        Err(usage) => return Some(usage.error.message),
    };
    use crate::custody::open::{Custody, Role};
    match check::evaluate(&args, Custody::of(Role::Read)).map(|(checked, _)| checked) {
        Err(e) => Some(e.message),
        // It names a commit unless the policy itself stopped it.
        Ok(checked) if checked.commit.is_empty() => Some(checked.outcome.findings.first().map_or_else(String::new, |found| found.detail.clone())),
        Ok(_) => None,
    }
}

fn short(id: &gix_hash::ObjectId) -> String {
    id.to_string().chars().take(12).collect()
}

fn name(text: &str) -> String {
    let text = text.trim_start_matches("refs/remotes/");
    if text.chars().count() <= NAME { text.to_owned() } else { text.chars().take(NAME - 3).chain("...".chars()).collect() }
}

/// Whether the default branch that this clone remembers is still the one that the policy protects.
fn default_branch(clone: &Checkout, target: Option<&str>) -> FenceResult<Option<String>> {
    let raw = git::optional(&clone.admin.common, ORIGIN_HEAD, 8192)?.unwrap_or_default();
    let branch = str::from_utf8(&raw).ok().and_then(|line| line.trim_end().strip_prefix("ref: "));
    if branch.is_some_and(|branch| !branch.starts_with("refs/remotes/origin/")) {
        return Ok(None);
    }
    // Asked for by its own name: the usual search would take `origin/main` in its place.
    let tip = match branch {
        Some(branch) => clone.exact(branch)?,
        None if raw.is_empty() => return Ok(None),
        None => str::from_utf8(&raw).ok().and_then(|hex| gix_hash::ObjectId::from_hex(hex.trim_end().as_bytes()).ok()),
    };
    let Some(tip) = tip else {
        return Ok(branch.map(|branch| {
            format!("git: origin/HEAD is dangling ({} is missing). Run `git remote set-head origin -a`.", name(branch))
        }));
    };
    let Some(target) = target else { return Ok(None) };
    let plain = target.trim_start_matches("refs/remotes/");
    if plain == "origin/HEAD" || branch.is_some_and(|branch| name(branch) == name(plain)) {
        return Ok(None);
    }
    let Ok(Target { tip: protected, .. }) = clone.target(Some(target)) else { return Ok(None) };
    if tip == protected && !(branch.is_some() && plain.starts_with("origin/")) {
        return Ok(None);
    }
    Ok(Some(format!(
        "git: origin/HEAD ({} {}) differs from configured target ({} {}). This may be intentional or origin/HEAD may be stale. \
         If the default branch moved, run `git remote set-head origin -a`.",
        name(branch.unwrap_or("origin/HEAD")), short(&tip), name(target), short(&protected),
    )))
}

/// The day in UTC, as a policy writes it.
fn today() -> String {
    const DAY: i64 = 86_400;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let month = month_of_unix(now);
    let before = (1..31).take_while(|days| month_of_unix(now - days * DAY) == month).count();
    format!("{}-{:02}", month_str(month), before + 1)
}

fn waivers(text: &[u8]) -> Row {
    let rows = str::from_utf8(text).ok().and_then(|text| toml::from_str::<toml::Table>(text).ok());
    let Some(rows) = rows else { return ("FAIL", format!("waivers: cannot read {}", FILES[3])) };
    let today = today();
    let ends = rows.get("waiver").and_then(toml::Value::as_array).into_iter().flatten().map(|row| row.get("expires").and_then(toml::Value::as_str));
    // One without a date never ends, and the check refuses it.
    let (expired, active): (Vec<_>, Vec<_>) = ends.partition(|end| end.is_none_or(|end| end < today.as_str()));
    if expired.is_empty() {
        ("OK", format!("waivers: {} active, 0 expired", active.len()))
    } else {
        ("FAIL", format!("waivers: {} expired waiver(s) in {}", expired.len(), FILES[3]))
    }
}
