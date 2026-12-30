//! `goodfence cpp-import`: proposes `[layers.cpp]` from a compilation database or an Unreal project.
use super::import_session::{self, Answer, Purpose, Session, refused};
use crate::{
    authority::{Config, FILES, layers::cpp::CppSearch},
    graph::Rule,
    stop::safe_display_text,
    types::FenceResult,
};
use compdb::{DBProposal, Request};
use std::{collections::{BTreeMap, BTreeSet}, path::PathBuf};

pub mod compdb;
mod compare;
pub mod profiles;
mod reading;
pub mod tables;
pub mod unreal;

pub const USAGE: &str = "\
goodfence cpp-import (--unreal | --db FILE | --colcon DIR)...
                     [--map-prefix ABS=REL]... [--scope PATTERN]...
                     [--root DIR] [--write | --verify]
  Read from the build where the compiler looks for headers, and print the tables
  [[layers.cpp.search]] for the policy. It runs no command of the build.
  --unreal              the modules of an Unreal project, with rules between them
  --db FILE             a compile_commands.json
  --colcon DIR          every DIR/*/compile_commands.json
  --map-prefix ABS=REL  a folder of the build machine and its place in the repository
  --scope PATTERN       only the source files that match
  --write               append the tables to .goodfence/config.toml; needs a person at a terminal
  --verify              compare the policy of the last commit with the build
  Exit code: 0 complete, 1 a person has to look, 2 cannot decide.";

struct Options {
    request: Request,
    root: PathBuf,
    purpose: Purpose,
}

fn parse(args: &[String]) -> FenceResult<Options> {
    let (mut request, mut root, mut purpose) = (Request::default(), PathBuf::from("."), Purpose::Propose);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let wanted = match arg.as_str() {
            "--write" => Purpose::Write,
            "--verify" => Purpose::Verify,
            "--unreal" => {
                request.unreal = true;
                continue;
            }
            _ => {
                let (name, attached) = arg.split_once('=').map_or((arg.as_str(), None), |(name, value)| (name, Some(value.to_owned())));
                if !matches!(name, "--db" | "--colcon" | "--map-prefix" | "--scope" | "--root") {
                    return Err(refused("unknown option; see `goodfence cpp-import --help`"));
                }
                let value = attached.or_else(|| args.next().filter(|value| !value.starts_with("--")).cloned());
                let value = value.ok_or_else(|| refused(format!("{name}: the value is missing")))?;
                match name {
                    "--db" => request.databases.push(value.into()),
                    "--colcon" => request.colcon.push(value.into()),
                    "--scope" => request.scopes.push(value),
                    "--root" => root = value.into(),
                    _ => {
                        let (build, here) = value.split_once('=').ok_or_else(|| refused("--map-prefix: write ABS=REL"))?;
                        request.mappings.push((build.into(), here.into()));
                    }
                }
                continue;
            }
        };
        purpose = purpose.and(wanted)?;
    }
    Ok(Options { request, root, purpose })
}

/// Combinations that have no meaning.
fn check(Options { request, purpose, .. }: &Options) -> FenceResult<()> {
    let has_database = request.has_database();
    if !has_database && !request.unreal {
        return Err(refused("supply --db, --colcon or --unreal"));
    }
    if !has_database && !(request.mappings.is_empty() && request.scopes.is_empty()) {
        return Err(refused("--map-prefix and --scope require a database"));
    }
    if !request.scopes.is_empty() && (request.unreal || *purpose == Purpose::Verify) {
        return Err(refused("--scope conflicts with --unreal and --verify"));
    }
    Ok(())
}

/// What a run proposes: the search of a database, the modules of an Unreal project, or both together.
struct Wanted {
    db: Option<DBProposal>,
    unreal: Option<unreal::Proposal>,
}

impl Wanted {
    fn read(session: &Session, request: &Request) -> FenceResult<Self> {
        let db = if request.has_database() { Some(compdb::read(session, request)?) } else { None };
        let unreal = if request.unreal { Some(unreal::propose(session, db.as_ref())?) } else { None };
        Ok(Self { db, unreal })
    }

    fn profiles(&self) -> &[CppSearch] {
        let of_database = || self.db.as_ref().map_or(&[][..], |db| &db.profiles);
        self.unreal.as_ref().map_or_else(of_database, |unreal| &unreal.cpp.search)
    }

    fn rules(&self) -> &[Rule] {
        self.unreal.as_ref().map_or(&[], |unreal| &unreal.rules)
    }

    fn is_complete(&self) -> bool {
        self.unreal.as_ref().map_or_else(|| self.db.as_ref().is_some_and(|db| db.exit_code == 0), |unreal| unreal.exit_code == 0)
    }

    /// Everything for a policy that has nothing of it yet.
    fn tables(&self) -> String {
        self.unreal.as_ref().map_or_else(|| tables::search(self.profiles()), |unreal| unreal.tables().trim_end().to_owned())
    }

    fn differences(&self, session: &Session, config: &Config, text: &str) -> FenceResult<BTreeSet<&'static str>> {
        match (&self.unreal, &self.db) {
            (Some(unreal), db) => {
                let mut found = unreal::drift::differences(session, config, text, unreal);
                if let Some(db) = db {
                    found.extend(compare::coverage(&session.listing, db, &[])?);
                }
                Ok(found)
            }
            (None, Some(db)) => compare::differences(config, &session.listing, db),
            (None, None) => Ok(BTreeSet::new()),
        }
    }

    /// Counts and examples. A database can hold secrets, so of a command line only the names of options are quoted.
    fn describe(&self, blocked: &BTreeMap<String, String>, lines: &mut Vec<String>) {
        let mut counts: BTreeMap<String, u32> = BTreeMap::new();
        if let Some(db) = &self.db {
            lines.extend(db.examples.iter().map(|(what, digest)| format!("{what} sha256={digest}")));
            lines.extend(db.options.iter().take(16).map(|name| format!("unsupported-option {}: it could change where headers are found", safe_display_text(name))));
            if db.options.len() > 16 {
                lines.push(format!("unsupported-option: {} more", db.options.len() - 16));
            }
            lines.extend(db.uncovered.iter().take(16).map(|path| {
                let cause = blocked.get(path).map(|cause| format!(": {cause}")).unwrap_or_default();
                format!("uncovered {}{cause}", safe_display_text(path))
            }));
            counts.extend(["databases", "rows", "variants", "scope", "tus", "uncovered"].map(|name| (name.into(), 0)));
            counts.extend(db.audits.iter().cloned());
        }
        if counts.get("forced-header").is_some_and(|count| *count > 0) {
            lines.push("Forced header contents and transitive edges are outside the proposal.".into());
        }
        if counts.contains_key("windows-path") {
            lines.push("The database has paths of Windows. Run the import there, or make the database again on this system.".into());
        }
        let mut manual: BTreeMap<String, u32> = self.db.iter().flat_map(|db| db.manual.iter().cloned()).collect();
        if let Some(unreal) = &self.unreal {
            lines.push("UHT matching applies repository-wide.".into());
            lines.extend(unreal.lines());
            if unreal.audits.contains_key("unread-build") {
                lines.push("Goodfence cannot say what the unread lines add. Write the names out in the build file, or add the engine headers that you reviewed to external_headers.".into());
            }
            counts.extend(unreal.audits.clone());
            manual.clone_from(&unreal.notes.manual);
        }
        lines.push(counts.iter().map(|(name, count)| format!("{name}={count}")).collect::<Vec<_>>().join(" "));
        lines.extend(manual.iter().map(|(why, count)| format!("manual {why}={count}")));
    }

    /// Whether the files outside of the repository are still the ones that this was read from.
    fn verify(&self, request: &Request) -> FenceResult<()> {
        self.db.as_ref().map_or(Ok(()), |db| compdb::verify(request, db))
    }
}

/// How many tables there are with those of the policy.
fn count<'a>(known: impl Iterator<Item = &'a String>, new: impl Iterator<Item = &'a String>) -> usize {
    known.chain(new).collect::<BTreeSet<_>>().len()
}

/// `last` runs directly before the end, or before the policy is written.
fn execute(options: &Options, last: impl FnOnce()) -> FenceResult<Answer> {
    let Options { request, root, purpose } = options;
    let session = import_session::open(root, "cpp", *purpose)?;
    let cpp = session.config.layers().cpp.as_ref();
    if *purpose == Purpose::Write && cpp.is_none() && !request.unreal {
        return Err(refused("writing the tables requires an existing C++ policy: a rule with \"cpp\" and `[layers.cpp]`"));
    }
    let wanted = Wanted::read(&session, request)?;
    let mut lines = Vec::new();
    wanted.describe(&session.listing.blocked, &mut lines);

    let mut review: BTreeSet<String> = session.drift.clone();
    let profiles = count(cpp.iter().flat_map(|cpp| &cpp.search).map(|profile| &profile.id), wanted.profiles().iter().map(|profile| &profile.id));
    let rules = count(session.config.rules().iter().map(|rule| &rule.id), wanted.rules().iter().map(|rule| &rule.id));
    lines.push(format!("combined profiles={profiles} rules={rules}"));
    if profiles.max(rules) > profiles::MOST {
        review.insert("policy-limit".into());
    }
    if !wanted.is_complete() {
        review.insert("incomplete".into());
    }
    if *purpose == Purpose::Verify {
        if let Some(unreal) = &wanted.unreal {
            lines.extend(unreal::drift::additions(&session.config, &session.listing, unreal));
        }
        if wanted.is_complete() {
            let text = session.texts.get(FILES[0]).map_or("", String::as_str);
            review.extend(wanted.differences(&session, &session.config, text)?.into_iter().map(str::to_owned));
        }
    } else if cpp.is_none() && !request.unreal {
        lines.push("Add [layers.cpp] with include_roots = [] and a reviewed C++ forbid rule.".into());
    }
    let mut is_read = true;
    if let Some(unreal) = &wanted.unreal {
        lines.extend(unreal.reading.lines());
        is_read = unreal.reading.is_complete();
    } else if let Some(db) = wanted.db.as_ref().filter(|db| !db.profiles.is_empty()) {
        let gaps = compare::gaps(&session, db)?;
        lines.extend(gaps.lines());
        is_read = gaps.reading.is_complete();
    }
    if !is_read {
        review.insert("unreadable".into());
    }

    if *purpose == Purpose::Write && review.is_empty() {
        let config = merge(&session, &wanted)?;
        last();
        return session.close_with(&config, lines, || wanted.verify(request));
    }
    last();
    wanted.verify(request)?;
    session.close(lines, &review, &wanted.tables())
}

/// The proposed tables that the policy does not have yet. It is refused if one of the same kind says something else.
fn missing<T: Clone + PartialEq>(known: &[T], proposed: &[T], id: impl Fn(&T) -> &String) -> FenceResult<Vec<T>> {
    if known.iter().any(|table| compare::is_managed(id(table)) && !proposed.contains(table)) {
        return Err(refused("conflicting or stale managed tables: the owner removes the tables `db-...` and `ue-...` that no longer fit the build"));
    }
    Ok(proposed.iter().filter(|table| !known.contains(table)).cloned().collect())
}

/// The config with the tables that it does not have yet.
fn merge(session: &Session, wanted: &Wanted) -> FenceResult<String> {
    let old = session.texts.get(FILES[0]).cloned().unwrap_or_default();
    let cpp = session.config.layers().cpp.as_ref();
    let profiles = missing(cpp.map_or(&[], |cpp| &cpp.search), wanted.profiles(), |profile| &profile.id)?;
    let known = if wanted.unreal.is_some() { session.config.rules() } else { &[] };
    let rules = missing(known, wanted.rules(), |rule| &rule.id)?;
    let marker = wanted.unreal.as_ref().filter(|_| !old.contains(unreal::MARK)).map(unreal::Proposal::marker);
    let tables = match (&wanted.unreal, cpp) {
        (Some(unreal), None) => {
            let marker = marker.map(|marker| marker + "\n").unwrap_or_default();
            format!("{marker}{}\n\n{}", tables::cpp(&unreal.cpp), tables::rules(&rules))
        }
        (unreal, cpp) => {
            // What a person added to the lists of headers cannot be joined with a new proposal by appending.
            let has_same_headers = |unreal: &unreal::Proposal| cpp.is_some_and(|cpp| cpp.external_headers == unreal.cpp.external_headers && cpp.generated_headers.is_empty());
            if !unreal.as_ref().is_none_or(has_same_headers) {
                return Err(refused("`[layers.cpp]` names other headers than the proposal: the owner changes `external_headers` and `generated_headers`"));
            }
            let parts = [marker.unwrap_or_default(), tables::search(&profiles), tables::rules(&rules)];
            parts.into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join("\n\n")
        }
    };
    let (text, config) = if tables.is_empty() { (old, session.config.clone()) } else { session.appended(&tables)? };
    if !wanted.differences(session, &config, &text)?.is_empty() {
        return Err(refused("incompatible managed policy or overlapping manual search"));
    }
    let cpp = config.layers().cpp.iter();
    let roots = cpp.flat_map(|cpp| {
        let of = |profile: &'_ CppSearch| [profile.quote_roots.clone(), profile.include_roots.clone(), profile.system_roots.clone()].concat();
        cpp.search.iter().flat_map(of).chain(cpp.include_roots.iter().cloned())
    });
    for root in roots {
        if root != "." && !session.listing.dirs.contains(&root) {
            return Err(refused(format!("missing C++ root: the policy names {root:?}, and the repository has no such folder")));
        }
    }
    Ok(text)
}

pub fn run(args: &[String]) -> i32 {
    let answer = parse(args).and_then(|options| {
        check(&options)?;
        options.purpose.needs_a_person("cpp-import")?;
        execute(&options, || ())
    });
    import_session::finish("cpp-import", answer)
}

#[cfg(test)]
mod tests;
