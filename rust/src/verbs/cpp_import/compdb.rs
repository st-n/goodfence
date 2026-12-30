//! Reads compilation databases: which folders the compiler searches for each source file. It runs no command, and only
//! the paths of [`Request`] are opened. What a row names is text.
use super::profiles::{self, Names, source_ending};
use crate::{
    authority::layers::cpp::CppSearch,
    policy_values as values,
    resolvers::ctx::Listing,
    types::{ErrorKind, FenceError, FenceResult},
    verbs::import_session::Session,
};
use command::{ForcedHeaders, Tally};
use folders::{Folders, Stop, accept, ensure, host_name};
use rows::{Call, Row};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

mod command;
mod folders;
mod pins;
mod rows;
mod windows;

pub use super::profiles::Chain;
pub use pins::Pin;
pub use rows::Item;

/// Of every list of options, and of the databases in one run.
const MOST: usize = 256;
const MAX_ROWS: usize = 100_000;
const MAX_ENTRIES: usize = 100_000;
const MAX_BYTES: u64 = 32 << 20;
const MAX_NAMES: usize = 16 << 20;

/// The options of the command that concern the databases.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub databases: Vec<PathBuf>,
    pub colcon: Vec<PathBuf>,
    /// A folder of the build and where it lies in the repository.
    pub mappings: Vec<(String, String)>,
    pub scopes: Vec<String>,
    pub unreal: bool,
}

impl Request {
    pub fn has_database(&self) -> bool {
        !(self.databases.is_empty() && self.colcon.is_empty())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DBProposal {
    pub profiles: Vec<CppSearch>,
    pub units: Vec<(String, Chain)>,
    /// Source files that no database names.
    pub uncovered: Vec<String>,
    pub audits: Vec<(String, u32)>,
    /// What a person has to decide, with how often it was found.
    pub manual: Vec<(String, u32)>,
    /// The options among them, without their values.
    pub options: Vec<String>,
    pub examples: Vec<(String, String)>,
    pub exit_code: i32,
    /// The files and folders that all this was read from.
    pub inputs: Vec<Pin>,
}

/// A cause names files that the user named, and never quotes what is in them: a database can hold secrets.
fn refused(message: &str, cause: &FenceError) -> FenceError {
    FenceError::new(ErrorKind::SnapshotMismatch, "goodfence-import-input", format!("{message}: {}", cause.message))
}

/// Says in which file or folder something was wrong.
fn at<T>(place: &Path, result: FenceResult<T>) -> FenceResult<T> {
    result.map_err(|e| FenceError::new(e.kind, e.code, format!("{}: {}", place.display(), e.message)))
}

/// `Err` stands for exit code 2: a file that is wrong in one row gives no proposal at all.
pub fn read(session: &Session, request: &Request) -> FenceResult<DBProposal> {
    read_as(session, request, cfg!(windows))
}

/// `on_windows`: the paths and command lines are those of Windows.
fn read_as(session: &Session, request: &Request, on_windows: bool) -> FenceResult<DBProposal> {
    let proposal = propose(session, request, on_windows).and_then(|proposal| check(&proposal).map(|()| proposal));
    proposal.map_err(|e| refused("invalid or unstable compilation database input", &e))
}

/// Whether the databases are still the ones that `proposal` was read from.
pub fn verify(_request: &Request, proposal: &DBProposal) -> FenceResult<()> {
    check(proposal).map_err(|e| refused("compilation database inputs changed", &e))
}

fn check(proposal: &DBProposal) -> FenceResult<()> {
    ensure(!proposal.inputs.is_empty(), "a proposal that was not read from a database")?;
    proposal.inputs.iter().try_for_each(|pin| at(pin.path(), pin.verify()))
}

fn propose(session: &Session, request: &Request, on_windows: bool) -> FenceResult<DBProposal> {
    let lists = [request.databases.len(), request.colcon.len(), request.mappings.len(), request.scopes.len()];
    ensure(lists[0] + lists[1] > 0 && lists.iter().all(|&len| len <= MOST), "no database, or too many options")?;
    ensure(request.scopes.is_empty() || !request.unreal, "a scope for an Unreal project")?;
    request.scopes.iter().try_for_each(|scope| values::selector("--scope", scope))?;
    let mut import = Import::new(session, request, on_windows)?;

    let absolute = |paths: &[PathBuf]| paths.iter().map(|path| at(path, pins::absolute(path))).collect::<FenceResult<Vec<_>>>();
    let (mut files, mut colcon) = (absolute(&request.databases)?, absolute(&request.colcon)?);
    let (mut inputs, mut seen) = (Vec::new(), BTreeSet::new());
    let mut entries = MAX_ENTRIES;
    colcon.sort();
    for folder in &colcon {
        let packages = at(folder, pins::list(folder, entries))?;
        entries -= packages.entries;
        at(folder, ensure(seen.insert(packages.pin.id()), "one folder twice"))?;
        ensure(files.len() + packages.databases.len() <= MOST, "too many databases")?;
        if packages.databases.is_empty() {
            import.manual("empty-discovery");
        }
        files.extend(packages.databases);
        inputs.push(packages.pin);
    }
    import.tally.counts.insert("databases", files.len() as u32);
    files.sort();
    let (mut bytes, mut rows_left) = (MAX_BYTES, MAX_ROWS);
    for path in &files {
        let (pin, data) = at(path, pins::read(path, bytes))?;
        bytes -= data.len() as u64;
        at(path, ensure(seen.insert(pin.id()), "one database twice"))?;
        inputs.push(pin);
        let parent = at(path, host_name(path.parent().unwrap_or(path)))?;
        let rows = at(path, rows::split(&data, rows_left))?;
        rows_left -= rows.len();
        for (before, row) in rows.into_iter().enumerate() {
            let added = rows::parse(row).and_then(|row| import.add(&parent, &row));
            added.map_err(|e| refused(&format!("{}: row {}", path.display(), before + 1), &e))?;
        }
    }
    import.finish(inputs)
}

struct Import<'a> {
    listing: &'a Listing,
    folders: Folders<'a>,
    forced: Option<ForcedHeaders>,
    sources: BTreeSet<&'a str>,
    /// The source files that this run is about, also those that nobody can open.
    scope: BTreeSet<&'a str>,
    tally: Tally,
    manual: BTreeMap<&'static str, u32>,
    options: BTreeSet<String>,
    /// The source files that search the same folders.
    groups: BTreeMap<Chain, BTreeSet<&'a str>>,
    names: Names,
}

const TOO_MANY_CHAINS: &str = "chain-limit";

impl<'a> Import<'a> {
    fn new(session: &'a Session, request: &Request, on_windows: bool) -> FenceResult<Self> {
        let listing = &session.listing;
        let included = |path: &&str| source_ending(path).is_some() && session.config.includes(path);
        let sources: BTreeSet<&str> = listing.files.keys().map(String::as_str).filter(included).collect();
        let in_scope = |path: &&str| request.scopes.is_empty() || crate::custody::paths::matches_posix_glob(path, &request.scopes);
        Ok(Self {
            listing,
            folders: Folders::new(&host_name(&session.root)?, &request.mappings, listing, on_windows)?,
            forced: request.unreal.then(|| ForcedHeaders::new(listing)),
            // No row can bind a file that nobody can open, but it was to be read.
            scope: sources.iter().copied().chain(listing.blocked.keys().map(String::as_str).filter(included)).filter(in_scope).collect(),
            sources,
            tally: Tally::default(),
            manual: BTreeMap::new(),
            options: BTreeSet::new(),
            groups: BTreeMap::new(),
            names: Names::new(MAX_NAMES),
        })
    }

    fn manual(&mut self, why: &'static str) {
        *self.manual.entry(why).or_default() += 1;
    }

    fn add(&mut self, parent: &str, row: &Row) -> FenceResult<()> {
        self.tally.count("rows");
        let mut outside = false;
        let (source, chain) = match self.read_row(parent, row, &mut outside) {
            Ok(unit) => unit,
            Err(Stop::Invalid) => return ensure(false, "a row that breaks a limit"),
            Err(Stop::Manual(why)) => {
                if !outside {
                    self.manual(why);
                }
                return Ok(());
            }
            Err(Stop::Option(name)) => {
                if !outside {
                    self.manual("unsupported-option");
                    self.options.insert(name);
                }
                return Ok(());
            }
            Err(Stop::Foreign) => {
                if !outside {
                    self.tally.count("windows-path");
                    self.manual("path");
                }
                return Ok(());
            }
        };
        if outside || self.manual.contains_key(TOO_MANY_CHAINS) {
            return Ok(());
        }
        if !self.groups.contains_key(&chain) {
            if self.groups.len() == MOST {
                self.manual(TOO_MANY_CHAINS);
                self.groups.clear();
                self.tally.counts.remove("duplicates");
                return Ok(());
            }
            chain.iter().flatten().try_for_each(|root| self.names.keep(root))?;
        }
        self.names.keep(source)?;
        if !self.groups.entry(chain).or_default().insert(source) {
            self.tally.count("duplicates");
        }
        Ok(())
    }

    /// The source file of a row and its folders. Rows `outside` the scope are read too: their file has to be sound.
    fn read_row(&mut self, parent: &str, row: &Row, outside: &mut bool) -> Result<(&'a str, Chain), Stop> {
        let cwd = self.folders.resolve(parent, &row.directory)?.host;
        let place = self.folders.resolve(&cwd, &row.file)?;
        let source = place.repo.and_then(|path| self.sources.get(path.as_str()).copied());
        // The policy has to be able to name the file.
        let source = source.filter(|path| values::path("from", path).is_ok() && values::selector("from", path).is_ok());
        let source = source.ok_or(Stop::Manual("unbound-tu"))?;
        *outside = !self.scope.contains(source);
        if *outside {
            self.tally.count("outside-scope");
        }
        let split;
        let words = match &row.call {
            Call::Words(words) => words,
            Call::Line(line) => {
                split = if self.folders.on_windows { windows::split(line)? } else { command::split(line)? };
                &split
            }
        };
        let chain = command::search_folders(words, &cwd, &place.host, &self.folders, self.forced.as_ref(), &mut self.tally)?;
        accept(!row.unknown, "unknown-field")?;
        Ok((source, chain))
    }

    fn finish(mut self, inputs: Vec<Pin>) -> FenceResult<DBProposal> {
        let covered: BTreeSet<&str> = self.groups.values().flatten().copied().collect();
        let uncovered: Vec<String> = self.scope.difference(&covered).map(|&path| path.to_owned()).collect();
        uncovered.iter().try_for_each(|path| self.names.keep(path))?;
        let mut profiles = Vec::new();
        if covered.is_empty() {
            self.manual("no-coverage");
        } else {
            match profiles::propose(self.listing.files.keys().map(String::as_str), &self.groups, &mut self.names)? {
                Some(found) => profiles = found,
                None => self.manual("profile-limit"),
            }
        }
        let each = |(chain, paths): (&Chain, &BTreeSet<&str>)| -> Vec<_> { paths.iter().map(|&path| (path.to_owned(), chain.clone())).collect() };
        let mut units: Vec<(String, Chain)> = self.groups.iter().flat_map(each).collect();
        units.sort_unstable();
        let totals = [
            ("tus", self.sources.len()),
            ("scope", self.scope.len()),
            ("uncovered", uncovered.len()),
            ("variants", units.len()),
            ("additional_variants", units.len() - covered.len()),
        ];
        self.tally.counts.extend(totals.map(|(what, count)| (what, count as u32)));
        let named = |counts: &BTreeMap<&'static str, u32>| counts.iter().map(|(&what, &count)| (what.to_owned(), count)).collect();
        Ok(DBProposal {
            exit_code: i32::from(!self.manual.is_empty() || !uncovered.is_empty()),
            audits: named(&self.tally.counts),
            manual: named(&self.manual),
            options: self.options.into_iter().collect(),
            examples: self.tally.examples(),
            profiles,
            units,
            uncovered,
            inputs,
        })
    }
}

#[cfg(test)]
mod tests;
