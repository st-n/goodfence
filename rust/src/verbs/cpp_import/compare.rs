//! Whether a policy says the same as the build, and what the build writes that the repository does not have.
use super::{compdb::DBProposal, reading::Reading};
use crate::{
    authority::{Config, layers::cpp::{CppLayers, is_external}},
    graph::ascii,
    resolvers::{
        LayerError,
        cpp::{
            index::{Selectors, is_seed},
            scan_layers,
            types::{Candidates, ClosureSink, Probes},
        },
        ctx::{Ctx, Listing},
    },
    types::FenceResult,
    verbs::import_session::{Session, refused},
};
use std::collections::BTreeSet;

/// Examples of one kind.
const MOST_SHOWN: usize = 16;

/// Names that only an import gives.
pub fn is_managed(id: &str) -> bool {
    id.starts_with("db-") || id.starts_with("ue-")
}

/// What the policy has to say differently.
pub fn differences(config: &Config, listing: &Listing, db: &DBProposal) -> FenceResult<BTreeSet<&'static str>> {
    let mut found = BTreeSet::new();
    let profiles = config.layers().cpp.as_ref().map_or(&[][..], |cpp| &cpp.search);
    let (managed, by_hand): (Vec<_>, Vec<_>) = profiles.iter().partition(|profile| is_managed(&profile.id));
    if !managed.into_iter().eq(&db.profiles) {
        found.insert("profiles");
    }
    if config.rules().iter().any(|rule| is_managed(&rule.id)) {
        found.insert("rules");
    }
    let by_hand: Vec<String> = by_hand.into_iter().flat_map(|profile| &profile.from).cloned().collect();
    found.extend(coverage(listing, db, &by_hand)?);
    Ok(found)
}

/// Whether the patterns of the profiles give each source file exactly its folders, in a repository with these files.
pub fn coverage(listing: &Listing, db: &DBProposal, by_hand: &[String]) -> FenceResult<Option<&'static str>> {
    let mut probes = Probes::default();
    let from = Selectors::new(db.profiles.iter().map(|profile| profile.from.as_slice()));
    let by_hand = Selectors::new([by_hand]);
    let mut left: BTreeSet<_> = db.units.iter().map(|(path, [quote, include, system])| (path.as_str(), [quote, include, system])).collect();
    for path in listing.files.keys().filter(|path| is_seed(path)) {
        for found in from.matching(path, || probes.charge(path))? {
            let profile = &db.profiles[found];
            if !left.remove(&(path.as_str(), [&profile.quote_roots, &profile.include_roots, &profile.system_roots])) {
                return Ok(Some("coverage"));
            }
            if !by_hand.matching(path, || probes.charge(path))?.is_empty() {
                return Ok(Some("manual-profile-overlap"));
            }
        }
    }
    Ok((!left.is_empty()).then_some("coverage"))
}

/// What the search of the build did not find or could not read.
#[derive(Default)]
pub struct Gaps {
    /// A few headers that nobody finds and whose folder has the name of a build folder.
    generated: BTreeSet<(String, u32, String)>,
    pub reading: Reading,
}

impl ClosureSink for Gaps {
    fn error(&mut self, error: LayerError) -> FenceResult<()> {
        if error.cause == "cpp-missing-root" {
            return Err(refused(format!("{}: {}", error.path, error.cause)));
        }
        self.reading.fault(error);
        Ok(())
    }

    fn source(&mut self, path: &str) {
        self.reading.opened.insert(path.into());
    }

    fn found(&mut self, Candidates { reference, .. }: Candidates) -> FenceResult<()> {
        let (line, _, _, note) = &reference.site;
        if !matches!(note.as_str(), "quoted header miss" | "angle header miss") {
            return Ok(());
        }
        let name = reference.operand.get(1..reference.operand.len().saturating_sub(1)).unwrap_or_default();
        let folder = name.rsplit_once('/').map_or("", |(folder, _)| folder).to_lowercase();
        if is_external(name) && folder.split('/').any(|part| matches!(part, "build" | "generated")) {
            self.generated.insert((reference.source, *line, name.to_owned()));
            if self.generated.len() > MOST_SHOWN {
                self.generated.pop_last();
            }
        }
        Ok(())
    }
}

impl Gaps {
    /// A person decides whether the headers that the build seems to write belong into `generated_headers`.
    pub fn lines(&self) -> Vec<String> {
        let mut lines: Vec<_> = self.generated.iter().map(|miss| format!("generated-candidate {}", ascii(&serde_json::json!(miss).to_string()))).collect();
        lines.extend(self.reading.lines());
        lines
    }
}

/// Walks through the headers of all source files in the proposed folders.
pub fn gaps(session: &Session, db: &DBProposal) -> FenceResult<Gaps> {
    let units: BTreeSet<&str> = db.units.iter().map(|(path, _)| path.as_str()).collect();
    let cpp = session.config.layers().cpp.clone().unwrap_or_default();
    let ctx = Ctx {
        files: &[],
        cfg: session.config.layers(),
        listing: &session.listing,
        read: &*session.read,
        // The walk starts from the files that a compiler starts from, and from no other.
        includes: &|path| units.contains(path),
        unity: None,
    };
    let mut gaps = Gaps::default();
    scan_layers(&ctx, &CppLayers { search: db.profiles.clone(), ..cpp }, &[], &mut gaps)?;
    gaps.reading.settle(db.units.iter().map(|(path, _)| path), &|path| session.config.includes(path));
    Ok(gaps)
}
