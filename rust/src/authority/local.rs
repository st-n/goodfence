#![forbid(unsafe_code)]
//! A policy that only one clone has, and what its owner accepted.
//!
//! [`Own`] is the one of version 2. Everything else reads the pin of version 1, and never writes.

use crate::custody::open::{Custody, Role, What};
use super::{FILES, Finding, Policy};
use crate::{
    git::{self, Dir, admin::Admin, belonging::OWN_NOTE},
    graph::{invalid, sha256},
    law::{self, policy2},
    resolvers::Sources,
    sys,
    types::{
        CanonicalRootKey, DirEntryMeta, EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity,
    },
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::{
    collections::BTreeMap,
    fmt,
    marker::PhantomData,
    path::Path,
    time::{Duration, Instant},
};

/// Same byte limits as Stop's policy reader and Python's safe_read_repo_file.
const DOCUMENT_LIMIT: u64 = 16 * 1024 * 1024;
const PIN_LIMIT: u64 = 1024 * 1024;
pub(crate) const PIN_FILE: &str = "goodfence-policy-pin.json";
const PRIVATE_PIN_NAMESPACE: &str = "pins";

/// Bytes and mode must come from the same verified observation.
/// An I/O or custody failure is never represented as `VerifiedAbsent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileState<'a> {
    /// Confirmed absent from the directory listing on the same snapshot.
    VerifiedAbsent,
    /// Confirmed regular file with raw bytes and POSIX execute bit.
    Regular { bytes: &'a [u8], executable: bool },
    /// Confirmed symbolic link (no payload digest).
    Symlink,
    /// Confirmed non-regular, non-symlink entry (no payload digest).
    Other,
}

// Field order and BTreeMap reproduce Python's json.dumps(indent=2, sort_keys=True).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    // Both nullable fields are required explicitly, even for an absent record.
    #[serde(deserialize_with = "Option::deserialize")]
    mode: Option<String>,
    present: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    sha256: Option<String>,
}

impl Entry {
    fn snapshot(state: FileState<'_>) -> Self {
        let (mode, digest) = match state {
            FileState::VerifiedAbsent => (None, None),
            FileState::Regular { bytes, executable } => (
                Some(if executable { "100755" } else { "100644" }),
                Some(sha256(bytes)),
            ),
            FileState::Symlink => (Some("120000"), None),
            FileState::Other => (Some("other"), None),
        };
        Self {
            mode: mode.map(String::from),
            present: mode.is_some(),
            sha256: digest,
        }
    }

    fn coherent(&self) -> bool {
        match (self.present, self.mode.as_deref(), self.sha256.as_deref()) {
            (false, None, None) | (true, Some("120000" | "other"), None) => true,
            (true, Some("100644" | "100755"), Some(hex)) => {
                hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            }
            _ => false,
        }
    }

    fn summary(&self) -> String {
        let mode = self.mode.as_deref().unwrap_or("None");
        let hash = self.sha256.as_deref().unwrap_or("absent");
        format!("mode={mode} sha={hash:.12}")
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(deserialize_with = "unique_files")]
    files: BTreeMap<String, Entry>,
    schema: u8,
}

// Serde structs can also be deserialized from positional arrays; pins require named fields.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Named<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Named<T> {
            type Value = Object<T>;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("a pin object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        de.deserialize_map(Named(PhantomData))
    }
}

// A derived BTreeMap decoder would silently keep the last occurrence of a duplicate path.
fn unique_files<'de, D: Deserializer<'de>>(de: D) -> Result<BTreeMap<String, Entry>, D::Error> {
    struct Files;
    impl<'de> Visitor<'de> for Files {
        type Value = BTreeMap<String, Entry>;

        fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt.write_str("an object keyed by policy path")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut files = BTreeMap::new();
            while let Some(path) = map.next_key::<String>()? {
                if !FILES.contains(&path.as_str()) || files.contains_key(&path) {
                    return Err(de::Error::custom("unknown or repeated policy path"));
                }
                files.insert(path, map.next_value::<Object<Entry>>()?.0);
            }
            Ok(files)
        }
    }
    de.deserialize_map(Files)
}

/// Errors produced by strict schema-1 pin decoding, encoding, or selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinError {
    Json,
    UnsupportedSchema,
    InvalidFiles,
    NonCanonical,
    UnknownPath,
}

/// Validated schema-1 four-document local policy pin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalPin(Document);

impl LocalPin {
    /// Construct a pin from observations ordered identically to `authority::FILES`.
    pub fn snapshot(states: [FileState<'_>; FILES.len()]) -> Self {
        let files = FILES
            .into_iter()
            .zip(states)
            .map(|(path, state)| (path.to_owned(), Entry::snapshot(state)))
            .collect();
        Self(Document { files, schema: 1 })
    }

    /// Encode canonical writer bytes matching Python `json.dumps(indent=2, sort_keys=True) + "\n"`.
    pub fn encode(&self) -> Result<Vec<u8>, PinError> {
        let mut bytes = serde_json::to_vec_pretty(&self.0).map_err(|_| PinError::Json)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Strict complete schema-1 reader: accepts reordered keys and alternate whitespace,
    /// while requiring unique named object keys, explicit presence/mode/sha256 (including nulls),
    /// coherent entry triples, and all four policy documents.
    pub fn decode_typed(bytes: &[u8]) -> Result<Self, PinError> {
        let Object(doc): Object<Document> =
            serde_json::from_slice(bytes).map_err(|_| PinError::Json)?;
        if doc.schema != 1 {
            return Err(PinError::UnsupportedSchema);
        }
        if doc.files.len() != FILES.len()
            || !FILES
                .iter()
                .all(|path| doc.files.get(*path).is_some_and(Entry::coherent))
        {
            return Err(PinError::InvalidFiles);
        }
        Ok(Self(doc))
    }

    /// Exact-byte oracle for the canonical writer and its round-trip fixtures.
    pub fn decode(bytes: &[u8]) -> Result<Self, PinError> {
        let pin = Self::decode_typed(bytes)?;
        if pin.encode()? != bytes {
            return Err(PinError::NonCanonical);
        }
        Ok(pin)
    }

    /// Produce a new pin replacing only the `selected` policy paths from `current`.
    pub fn updated(&self, current: &Self, selected: &[&str]) -> Result<Self, PinError> {
        let mut next = self.0.clone();
        for &path in selected {
            let entry = next.files.get_mut(path).ok_or(PinError::UnknownPath)?;
            entry.clone_from(&current.0.files[path]);
        }
        Ok(Self(next))
    }

    /// Compare `selected` paths between `self` (pinned) and `current` (observed).
    pub fn verify(&self, current: &Self, selected: &[&str]) -> Result<Vec<Finding>, PinError> {
        let mut findings = Vec::new();
        for &path in selected {
            let expected = self.0.files.get(path).ok_or(PinError::UnknownPath)?;
            let actual = &current.0.files[path];
            if expected != actual {
                findings.push(
                    Finding::new(
                        "policy-drift",
                        path,
                        path,
                        &expected.summary(),
                        &actual.summary(),
                        "the local policy changed since its owner confirmed it",
                    )
                    .at(1, format!("{path}\0{path}")),
                );
            }
        }
        Ok(findings)
    }
}

/// A policy of version 2 that only this clone has. Git leaves its folder out, so no commit says what it was before. The
/// target of the law is the copy that the owner accepted last. The copy lies outside the repository, once for a clone with
/// all its work trees, and a note in the Git folder has its digest. Its first line is the commit at which the owner
/// accepted the first one, which no later yes moves. So one of the two alone cannot be taken away, replaced or
/// set back to an older one. Whoever changes both has the rights of the owner, and nothing here can tell the two apart.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Own {
    /// The policy files of this work tree.
    pub folder: Sources,
    accepted: Result<Vec<u8>, &'static str>,
    /// What came after this commit is judged when the server has nothing to compare with. `None` if that is not known.
    pub start: Option<String>,
}

const NEVER: &str = "no person has accepted this policy, which only this clone has. The owner runs `goodfence accept` at a terminal";
const DAMAGED: &str = "the copy of the policy that the owner accepted for this clone is missing, damaged or not the last one. It lies in the \
    folder for the state of goodfence, so also look whether the clone was moved or that folder is another one now. The owner runs \
    `goodfence accept` at a terminal";
const NEVER_ELSEWHERE: &str = "no person has accepted the policy that only this clone has. The owner runs `goodfence accept` at a \
    terminal, in the work folder with .goodfence/config.toml";
pub(crate) const TEAM: &str = "the protected branch has a policy for everybody, and this clone has one of its own. The owner runs \
    `goodfence detach` at a terminal, which ends the one of this clone";

/// Whether these files are a policy of version 2 for one clone, also if something else in them is wrong.
fn is_own(files: &Sources) -> bool {
    let mode = |raw| toml::from_str::<toml::Table>(str::from_utf8(raw).ok()?).ok()?.remove("mode");
    law::takes(files) && files.get(FILES[0]).and_then(|raw| mode(raw)).is_some_and(|mode| mode.as_str() == Some("local"))
}

/// Why nothing passes in a clone whose note says `local`, if `Own` finds nothing there. A policy of version 1 is here or
/// has left its pin. One of version 2 that waits for its owner can lie in another work folder.
pub(crate) fn without_yes(admin: &Admin) -> FenceResult<&'static str> {
    let has_pin = |dir| git::entry(dir, PIN_FILE).map(|pin| pin.is_some());
    let is_older = has_pin(&admin.git)? || has_pin(&admin.common)? || policy_folder(admin, admin.custody)?.contains_key(FILES[0]);
    Ok(if is_older { super::OLDER_LOCAL } else { NEVER_ELSEWHERE })
}

fn policy_folder(admin: &Admin, custody: Custody) -> FenceResult<Sources> {
    let mut files = Sources::new();
    match git::entry(&admin.root, ".goodfence")? {
        None => return Ok(files),
        Some(found) if found.kind == EntryKind::Dir => {}
        Some(_) => return Err(invalid(".goodfence is a link or no folder; put the folder itself there")),
    }
    let folder = custody.folder(&admin.root, ".goodfence")?;
    let entries = folder.read_dir_entries()?;
    for path in FILES {
        let name = path.strip_prefix(".goodfence/").ok_or_else(git::invalid)?;
        if let Observation::Present { bytes, .. } = read_entry(&folder, &entries, name, DOCUMENT_LIMIT, custody, What::Policy)? {
            files.insert(path.into(), bytes);
        }
    }
    Ok(files)
}

impl Own {
    /// `None` if nothing says that this clone has such a policy, or ever had one.
    pub(crate) fn read(admin: &Admin) -> FenceResult<Option<Self>> {
        Self::read_for(admin, admin.custody)
    }

    pub(crate) fn read_for(admin: &Admin, custody: Custody) -> FenceResult<Option<Self>> {
        let note = match custody.optional(&admin.common, OWN_NOTE, What::Pin, 1024) {
            Err(e) if e.kind == ErrorKind::UnsafeAcl => {
                // Even without a private copy, an untrusted note still means a policy was expected.
                return Ok(Some(Self { folder: policy_folder(admin, custody)?, accepted: Err(DAMAGED), start: None }));
            }
            result => result?,
        };
        let copy = match Self::copy(admin) {
            Err(err) if err.kind == ErrorKind::ConcurrentChurn => return Err(err),
            copy => copy,
        };
        let folder = policy_folder(admin, custody);
        let expected = note.is_some() || matches!(copy, Ok(Some(_)));
        if !expected && !folder.as_ref().is_ok_and(is_own) {
            return Ok(None);
        }
        let (start, accepted) = match (note, copy) {
            (Some(note), Ok(Some(copy))) if &*note == sha256(&copy).as_bytes() => Self::parts(&copy).ok_or(DAMAGED),
            _ if expected => Err(DAMAGED),
            _ => Err(NEVER),
        }
        .map_or_else(|why| (None, Err(why)), |(start, config)| (start, Ok(config)));
        Ok(Some(Self { folder: folder?, accepted, start }))
    }

    fn copy(admin: &Admin) -> FenceResult<Option<Vec<u8>>> {
        let (Some(dir), clone) = law::approval::folder(admin, false)? else { return Ok(None) };
        let name = format!("{clone}.toml");
        if git::entry(&dir, &name)?.is_none() {
            return Ok(None);
        }
        crate::custody::acl::read_private(&dir, &name, DOCUMENT_LIMIT).map(Some)
    }

    /// The commit in the first line, and the policy behind it.
    fn parts(copy: &[u8]) -> Option<(Option<String>, Vec<u8>)> {
        let (start, config) = copy.split_at_checked(memchr::memchr(b'\n', copy)?)?;
        let start = str::from_utf8(start).ok()?;
        is_own(&Self::files(&config[1..])).then(|| (Some(start.to_owned()).filter(|start| !start.is_empty()), config[1..].to_vec()))
    }

    fn files(config: &[u8]) -> Sources {
        Sources::from([(FILES[0].to_owned(), config.to_vec())])
    }

    /// The policy that the owner accepted last, or why nobody can say what it was.
    pub(crate) fn accepted(&self) -> Result<Sources, &'static str> {
        self.accepted.as_deref().map(Self::files).map_err(|why| *why)
    }

    /// Whether a person ever accepted a policy here, as far as anything still says so.
    pub(crate) fn has_record(&self) -> bool {
        self.accepted != Err(NEVER)
    }

    /// Whether the folder has what the owner accepted.
    pub(crate) fn is_as_accepted(&self) -> bool {
        self.accepted.as_deref().is_ok_and(|accepted| self.folder.get(FILES[0]).is_some_and(|now| now == accepted))
    }

    /// The policy of the change. A work folder without the file goes by what the owner accepted: Git does not copy the file
    /// into a new one, and whoever deletes it gains nothing.
    pub(crate) fn proposed(&self) -> Result<Sources, &'static str> {
        if self.folder.contains_key(FILES[0]) { Ok(self.folder.clone()) } else { self.accepted() }
    }

    /// What `check` and `doctor` say if the folder has something else.
    pub(crate) fn difference(&self) -> Option<&'static str> {
        if self.is_as_accepted() {
            None
        } else if !self.folder.contains_key(FILES[0]) {
            Some("[THIS CLONE ALONE] this work folder has no .goodfence/config.toml. The policy that the owner accepted for this \
                clone judges here too")
        } else if is_own(&self.folder) {
            Some("[THIS CLONE ALONE] .goodfence/config.toml is not the policy that the owner accepted for this clone. The accepted one \
                judges too, until the owner runs `goodfence accept` at a terminal")
        } else {
            Some("[THIS CLONE ALONE] .goodfence/config.toml is not a policy for this clone alone any more. The one that the owner \
                accepted judges too, until the owner runs `goodfence detach` at a terminal, which ends it")
        }
    }

    /// The policy in the folder, if a person has to decide about it.
    pub(crate) fn undecided(&self) -> FenceResult<Option<&[u8]>> {
        if self.is_as_accepted() || self.accepted.is_ok() && !self.folder.contains_key(FILES[0]) {
            return Ok(None);
        }
        match self.folder.get(FILES[0]) {
            Some(now) if is_own(&self.folder) => Ok(Some(now)),
            Some(_) if self.accepted.is_ok() && law::takes(&self.folder) => Ok(None),
            Some(_) if !law::takes(&self.folder) => Err(invalid("the policy in .goodfence/ is of version 1; `goodfence migrate --write` makes version 2 of it")),
            _ => Err(invalid("there is no policy for this clone alone in .goodfence/ that could be accepted. Copy the file from another work \
                folder, or end this policy with `goodfence detach`")),
        }
    }

    /// Where the policies that the owner accepts from now on began, and whether that is decided only now.
    pub(crate) fn beginning(own: Option<&Self>, admin: &Admin) -> FenceResult<(Option<String>, bool)> {
        match own {
            Some(own) if own.has_record() => Ok((own.start.clone(), false)),
            _ => Ok((admin.try_resolve("HEAD")?.map(|head| head.oid.to_string()), true)),
        }
    }

    /// What `config` says, and what it changes in the accepted one, for the owner.
    pub(crate) fn changes(own: Option<&Self>, config: &[u8]) -> FenceResult<Vec<String>> {
        let old = own.and_then(|own| own.accepted.as_deref().ok()).map(|raw| policy2::read(&Self::files(raw))).transpose()?.flatten();
        let new = policy2::read(&Self::files(config))?.ok_or_else(git::invalid)?;
        if new.config.target.is_none() {
            return Err(invalid(format!("name the branch to compare with in {}, for example target = \"origin/main\"", FILES[0])));
        }
        let (now, before) = (policy2::render(&new)?, old.as_ref().map(policy2::render).transpose()?);
        let mut lines = vec!["The policy that only this clone has:".to_owned()];
        let before: Vec<_> = before.iter().flat_map(|text| text.lines()).collect();
        lines.extend(before.iter().filter(|line| now.lines().all(|new| new != **line)).map(|line| format!("  - {line}")));
        let sign = |line: &str| if old.is_none() || before.contains(&line) { ' ' } else { '+' };
        lines.extend(now.lines().map(|line| format!("  {} {line}", sign(line))));
        match (&old, own) {
            (Some(old), _) => {
                let loosened = policy2::loosened(old, &new)?;
                lines.extend(loosened.iter().map(|f| format!("Allows more than before: {} {}", f.symbol, f.actual)));
            }
            (None, Some(Self { accepted: Err(why), .. })) => lines.push(format!("There is nothing to compare it with: {why}.")),
            _ => {}
        }
        Ok(lines)
    }

    /// Writes down what a person at a terminal has seen and accepted.
    pub(crate) fn remember(admin: &Admin, start: Option<&str>, config: &[u8]) -> FenceResult<()> {
        let (Some(dir), clone) = law::approval::folder(admin, true)? else { return Err(git::invalid()) };
        let copy = [start.unwrap_or_default().as_bytes(), b"\n", config].concat();
        let until = Instant::now() + Duration::from_secs(10);
        let _lock = dir.state_lock_until(until)?;
        sys::atomic_write_private_with(&dir, &format!("{clone}.toml"), &copy, sys::WriteBudget::Until(until))?;
        // The note comes last: a run that is cut off leaves two that do not fit, and then the owner is asked again.
        sys::atomic_write_profile_with(&admin.common, OWN_NOTE, sha256(&copy).as_bytes(), sys::WriteBudget::Until(until), || Ok(()))
    }

    /// Ends the policy in all work trees. Only a person at a terminal may ask for this.
    pub(crate) fn forget(admin: &Admin) -> FenceResult<()> {
        let (dir, clone) = law::approval::folder(admin, false)?;
        let name = format!("{clone}.toml");
        for (dir, name) in dir.iter().map(|dir| (dir, name.as_str())).chain([(&admin.common, OWN_NOTE)]) {
            if git::entry(dir, name)?.is_some() {
                dir.unlink_child(name)?;
            }
        }
        Ok(())
    }
}

/// One successful per-document observation in `authority::FILES` order.
/// Read errors must remain outside this type so they can never collapse to `VerifiedAbsent`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    /// Directory listing confirmed the entry does not exist.
    VerifiedAbsent,
    /// Unmodified bytes and descriptor identity from one verified read.
    Present {
        bytes: Vec<u8>,
        identity: FileIdentity,
    },
}

/// Stored pin acquisition result keeping absence, bytes, and I/O errors distinct.
#[derive(Clone, Debug)]
pub enum StoredPin<'a> {
    /// Directory listing confirmed no pin file exists in the selected slot.
    MissingPin,
    /// Unmodified pin bytes read from the selected slot.
    Present(&'a [u8]),
    /// I/O, custody, oversize, or churn error reading the pin file.
    Io(FenceError),
}

/// Verification failure modes separated strictly per CRAFT_CORE §2.
#[derive(Debug)]
pub enum LocalMismatch {
    /// Pin file does not exist in this worktree's slot.
    MissingPin,
    /// Valid schema-1 pin disagrees with one or more observed policy documents.
    Drift(Vec<Finding>),
    /// Stored pin bytes failed strict schema-1 decoding or coherence checks.
    Malformed(PinError),
    /// I/O, custody, oversize, or concurrent churn failure prevented verification.
    Io(FenceError),
}

/// Unified outcome when classifying a local authority state (including confirmed absence).
pub enum LocalStatus<'a> {
    /// Local policy exists and all four documents match the stored pin.
    Verified(&'a Policy),
    /// Confirmed absence (for example, no `.goodfence` directory exists).
    VerifiedAbsent,
    /// Local policy exists, but its pin file is absent from the worktree slot.
    MissingPin,
    /// Stored pin is valid schema-1, but one or more of the four documents drifted.
    Drift(Vec<Finding>),
    /// Stored pin failed strict schema-1 decoding or coherence checks.
    Malformed(PinError),
    /// I/O, custody, oversize, or churn failure prevented reading or verifying.
    Io(FenceError),
}

impl fmt::Debug for LocalStatus<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified(policy) => f.debug_tuple("Verified").field(&policy.digest).finish(),
            Self::VerifiedAbsent => f.write_str("VerifiedAbsent"),
            Self::MissingPin => f.write_str("MissingPin"),
            Self::Drift(findings) => f.debug_tuple("Drift").field(findings).finish(),
            Self::Malformed(err) => f.debug_tuple("Malformed").field(err).finish(),
            Self::Io(err) => f.debug_tuple("Io").field(err).finish(),
        }
    }
}

/// Result of inspecting a worktree where `.goodfence/` may be genuinely absent.
#[derive(Debug)]
pub enum WorktreeInspection {
    /// Directory listing confirmed `.goodfence/` does not exist in the worktree root.
    VerifiedAbsent,
    /// `.goodfence/` exists and was captured alongside its pin observation.
    Present(Box<Worktree>),
    /// I/O, custody, oversize, ambiguous entry, or churn prevented inspection.
    Io(FenceError),
}

/// Bind policy parsing and wire pin verification to the same observed bytes.
/// Descriptor identities remain transient and are never serialized into the pin.
pub struct LocalSnapshot {
    sources: Sources,
    policy: Policy,
    pin: LocalPin,
    identities: [Option<FileIdentity>; FILES.len()],
}

impl fmt::Debug for LocalSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSnapshot")
            .field("policy_digest", &self.policy.digest)
            .field("present", &self.present())
            .finish()
    }
}

impl LocalSnapshot {
    /// Build a snapshot from one observation per path in `authority::FILES` order.
    pub fn capture(files: [Observation; FILES.len()]) -> FenceResult<Self> {
        let mut sources = Sources::new();
        let mut identities = [None; FILES.len()];
        for ((path, identity), file) in FILES.into_iter().zip(&mut identities).zip(files) {
            if let Observation::Present {
                bytes,
                identity: id,
            } = file
            {
                if !matches!(id.mode, 0o100644 | 0o100755) || id.size != bytes.len() as u64 {
                    return Err(invalid(format!(
                        "inconsistent policy observation at {path}"
                    )));
                }
                *identity = Some(id);
                sources.insert(path.into(), bytes);
            }
        }
        let policy = Policy::load(&sources)?;
        if policy.config.mode != "local" {
            return Err(invalid("expected local policy"));
        }
        let pin = LocalPin::snapshot(std::array::from_fn(|i| match identities[i] {
            Some(id) => FileState::Regular {
                bytes: &sources[FILES[i]],
                executable: id.mode == 0o100755,
            },
            None => FileState::VerifiedAbsent,
        }));
        Ok(Self {
            sources,
            policy,
            pin,
            identities,
        })
    }

    pub fn pin(&self) -> &LocalPin {
        &self.pin
    }

    pub fn present(&self) -> [bool; FILES.len()] {
        self.identities.map(|id| id.is_some())
    }

    /// Only a complete four-document schema-1 pin match yields the borrowed policy.
    pub fn verified(&self, stored: StoredPin<'_>) -> Result<&Policy, LocalMismatch> {
        let bytes = match stored {
            StoredPin::MissingPin => return Err(LocalMismatch::MissingPin),
            StoredPin::Io(err) => return Err(LocalMismatch::Io(err)),
            StoredPin::Present(bytes) => bytes,
        };
        let drift = LocalPin::decode_typed(bytes)
            .and_then(|expected| expected.verify(&self.pin, &FILES))
            .map_err(LocalMismatch::Malformed)?;
        if !drift.is_empty() {
            return Err(LocalMismatch::Drift(drift));
        }
        Ok(&self.policy)
    }

    /// A fresh descriptor can identify a replaced file with identical bytes.
    /// Report descriptor identity drift separately from persisted pin drift.
    pub fn changed_identities(&self, next: &Self) -> Vec<&'static str> {
        FILES
            .into_iter()
            .enumerate()
            .filter_map(|(i, path)| (self.identities[i] != next.identities[i]).then_some(path))
            .collect()
    }
}

/// Platform-independent description of a selected local policy pin slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinSlotKind {
    /// Per-worktree slot inside the worktree's validated Git admin directory.
    Worktree { name: &'static str },
    /// Private state-directory slot keyed by canonical root identity.
    Private {
        namespace: &'static str,
        name: String,
    },
}

struct WorktreeSlot<'a> {
    dir: &'a Dir,
    name: &'static str,
}

fn worktree_slot(admin: &Admin) -> WorktreeSlot<'_> {
    // The attachment marker uses the same validated per-worktree handle.
    // A linked worktree never inherits the primary checkout's common pin.
    WorktreeSlot {
        dir: &admin.git,
        name: PIN_FILE,
    }
}

fn private_slot(key: &[u8]) -> PinSlotKind {
    PinSlotKind::Private {
        namespace: PRIVATE_PIN_NAMESPACE,
        name: format!("{}.json", sha256(key)),
    }
}

/// Compute the POSIX private pin slot from Git's resolved top level, matching
/// Python `hashlib.sha256(os.fsencode(top)).hexdigest()` including raw non-UTF-8 bytes.
#[cfg(unix)]
pub fn private_posix_slot(top: &Path) -> FenceResult<PinSlotKind> {
    use std::os::unix::ffi::OsStrExt;
    if !top.is_absolute() {
        return Err(invalid("missing absolute Git top level"));
    }
    Ok(private_slot(top.as_os_str().as_bytes()))
}

/// Compute the Windows private pin slot from the volume-bound canonical root key,
/// matching `cache::directory` encoding.
pub fn private_windows_slot(root: &CanonicalRootKey) -> FenceResult<PinSlotKind> {
    let key = serde_json::to_vec(root).map_err(|_| invalid("cannot encode canonical root key"))?;
    Ok(private_slot(&key))
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
struct DirectoryId(u128, u128);

impl From<FileIdentity> for DirectoryId {
    fn from(id: FileIdentity) -> Self {
        // Unrelated worktree writes can update directory timestamps without replacing it.
        Self(id.volume_id, id.file_id)
    }
}

/// Classification of differences between two independent worktree observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Logical bytes and pin text matched, but at least one handle identity changed.
    IdentityOnly,
    /// Root, admin handle, `.goodfence` dir, pin bytes, or document fingerprint changed.
    Churn,
}

/// Read-only observation of a single local worktree and its own pin slot.
pub struct Worktree {
    root: DirectoryId,
    admin: DirectoryId,
    directory: Option<DirectoryId>,
    documents: LocalSnapshot,
    stored: Observation,
}

impl fmt::Debug for Worktree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Worktree")
            .field("documents", &self.documents)
            .field("pin_present", &matches!(self.stored, Observation::Present { .. }))
            .finish()
    }
}

fn find_exact_entry(
    entries: &[DirEntryMeta],
    name: &str,
    kind: EntryKind,
) -> FenceResult<Option<FileIdentity>> {
    let mut matches = entries
        .iter()
        .filter(|e| e.raw_name.eq_ignore_ascii_case(name.as_bytes()));
    let Some(item) = matches.next() else {
        return Ok(None);
    };
    if item.raw_name != name.as_bytes() || item.kind != kind || matches.next().is_some() {
        return Err(invalid(format!(
            "ambiguous or invalid local policy entry {name}"
        )));
    }
    Ok(Some(item.identity))
}

impl Observation {
    fn from_file(bytes: crate::custody::open::Said, identity: FileIdentity) -> Self {
        Self::Present { bytes: bytes.into_bytes(), identity }
    }
}

fn read_entry(
    dir: &Dir,
    entries: &[DirEntryMeta],
    name: &str,
    limit: u64,
    custody: Custody,
    what: What,
) -> FenceResult<Observation> {
    match find_exact_entry(entries, name, EntryKind::File)? {
        Some(id) => {
            let (bytes, identity) = custody.read(dir, name, what, Some(&id), limit)?;
            Ok(Observation::from_file(bytes, identity))
        }
        None => Ok(Observation::VerifiedAbsent),
    }
}

fn read_documents(
    custody: Custody,
    admin: &Admin,
    expected_dir: &DirectoryId,
) -> FenceResult<[Observation; FILES.len()]> {
    let policy_dir = custody.folder(&admin.root, ".goodfence")?;
    if &DirectoryId::from(policy_dir.dir_identity()?) != expected_dir {
        return Err(git::churn());
    }
    let entries = policy_dir.read_dir_entries()?;
    let mut files = [const { Observation::VerifiedAbsent }; FILES.len()];
    for (file, path) in files.iter_mut().zip(FILES) {
        let name = path.strip_prefix(".goodfence/").ok_or_else(git::invalid)?;
        *file = read_entry(&policy_dir, &entries, name, DOCUMENT_LIMIT, custody, What::Policy)?;
    }
    Ok(files)
}

impl Worktree {
    /// Open and observe a local policy worktree read-only with no marker target constraint.
    pub fn open(root: &Path) -> FenceResult<Self> {
        Self::open_with_marker(root, None)
    }

    /// Open and observe a local policy worktree read-only, enforcing `marker` target if given.
    pub fn open_with_marker(root: &Path, marker: Option<&str>) -> FenceResult<Self> {
        let admin = Admin::open(root)?;
        Self::capture(&admin, marker, Custody::of(Role::Read))
    }

    pub(crate) fn for_check(root: &Path, custody: Custody) -> FenceResult<Self> {
        Self::capture(&Admin::open(root)?, None, custody)
    }

    /// Inspect a worktree path while keeping confirmed `.goodfence/` absence distinct
    /// from I/O, custody, oversize, ambiguous entry, and churn failures.
    pub fn inspect_path(root: &Path) -> WorktreeInspection {
        let inner = (|| -> FenceResult<Option<Self>> {
            let admin = Admin::open(root)?;
            let Some(expected_dir) = find_exact_entry(
                &admin.root.read_dir_entries()?,
                ".goodfence",
                EntryKind::Dir,
            )?
            .map(DirectoryId::from) else {
                return Ok(None);
            };
            Self::capture_dir(&admin, Some(expected_dir), None, Custody::of(Role::Read)).map(Some)
        })();
        match inner {
            Ok(Some(wt)) => WorktreeInspection::Present(Box::new(wt)),
            Ok(None) => WorktreeInspection::VerifiedAbsent,
            Err(err) => WorktreeInspection::Io(err),
        }
    }

    fn capture(admin: &Admin, marker: Option<&str>, custody: Custody) -> FenceResult<Self> {
        let directory = find_exact_entry(
            &admin.root.read_dir_entries()?,
            ".goodfence",
            EntryKind::Dir,
        )?
        .map(DirectoryId::from);
        Self::capture_dir(admin, directory, marker, custody)
    }

    fn capture_dir(
        admin: &Admin,
        directory: Option<DirectoryId>,
        marker: Option<&str>,
        custody: Custody,
    ) -> FenceResult<Self> {
        let WorktreeSlot { dir, name } = worktree_slot(admin);
        let files = match &directory {
            Some(expected) => read_documents(custody, admin, expected)?,
            None => [const { Observation::VerifiedAbsent }; FILES.len()],
        };
        // Reject mixed or unconfirmed settings before opening any pin.
        let documents = LocalSnapshot::capture(files)?;
        if let Some(target) = marker
            && documents.policy.config.target.as_deref() != Some(target)
        {
            return Err(invalid("local target differs from attachment"));
        }
        let stored = read_entry(dir, &dir.read_dir_entries()?, name, PIN_LIMIT, custody, What::Pin)
            .map_err(|e| if e.kind == ErrorKind::UnsafeAcl { FenceError { code: "goodfence-policy-pin", ..e } } else { e })?;
        Ok(Self {
            root: admin.root.dir_identity()?.into(),
            admin: dir.dir_identity()?.into(),
            directory,
            documents,
            stored,
        })
    }

    fn pin_observation(&self) -> StoredPin<'_> {
        match &self.stored {
            Observation::VerifiedAbsent => StoredPin::MissingPin,
            Observation::Present { bytes, .. } => StoredPin::Present(bytes.as_slice()),
        }
    }

    fn pin_bytes(&self) -> Option<&[u8]> {
        match &self.stored {
            Observation::VerifiedAbsent => None,
            Observation::Present { bytes, .. } => Some(bytes.as_slice()),
        }
    }

    /// The four documents by path, as they were read.
    pub(crate) fn sources(&self) -> &Sources {
        &self.documents.sources
    }

    /// Verify all four documents together against this worktree's own pin slot.
    pub fn verified(&self) -> Result<&Policy, LocalMismatch> {
        self.documents.verified(self.pin_observation())
    }

    /// Classify the observed worktree into `Verified`, `MissingPin`, `Drift`, `Malformed`, or `Io`.
    pub fn status(&self) -> LocalStatus<'_> {
        match self.verified() {
            Ok(policy) => LocalStatus::Verified(policy),
            Err(LocalMismatch::MissingPin) => LocalStatus::MissingPin,
            Err(LocalMismatch::Drift(findings)) => LocalStatus::Drift(findings),
            Err(LocalMismatch::Malformed(err)) => LocalStatus::Malformed(err),
            Err(LocalMismatch::Io(err)) => LocalStatus::Io(err),
        }
    }

    /// Presence bitmap aligned with `authority::FILES`.
    pub fn present(&self) -> [bool; FILES.len()] {
        self.documents.present()
    }

    /// Deterministic SHA-256 digest binding root, admin handle, `.goodfence` dir,
    /// all four document identities + contents (or confirmed absence), and the pin.
    pub fn binding_digest(&self) -> FenceResult<String> {
        let encoded = serde_json::to_vec(&self.binding()?).map_err(|_| invalid("cannot encode binding"))?;
        Ok(sha256(&encoded))
    }

    /// Bind exact contents to the handles used by the parser. `None` represents
    /// confirmed absence; an empty document still carries its own file identity.
    fn binding(&self) -> FenceResult<impl serde::Serialize + '_> {
        fn text(bytes: &[u8]) -> FenceResult<&str> {
            std::str::from_utf8(bytes).map_err(|_| invalid("invalid local evidence"))
        }

        let mut files = [None; FILES.len()];
        for (i, path) in FILES.iter().enumerate() {
            files[i] = match (
                self.documents.sources.get(*path),
                self.documents.identities[i],
            ) {
                (Some(bytes), Some(id)) => Some((id, text(bytes)?)),
                (None, None) => None,
                _ => return Err(invalid("incomplete document identity")),
            };
        }
        let Observation::Present { bytes, identity } = &self.stored else {
            return Err(git::invalid());
        };
        Ok((
            &self.root,
            &self.admin,
            &self.directory,
            files,
            (identity, text(bytes)?),
        ))
    }

    /// Compare two independent observations, each from a fresh `Admin` binding.
    pub fn change(&self, after: &Self) -> Option<Change> {
        if self.root != after.root
            || self.admin != after.admin
            || self.directory != after.directory
            || self.pin_bytes() != after.pin_bytes()
            || self.documents.pin.0.files != after.documents.pin.0.files
        {
            Some(Change::Churn)
        } else if self.stored != after.stored
            || self.documents.identities != after.documents.identities
        {
            Some(Change::IdentityOnly)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authority::{DiffLines, Scan, compare, findings},
        cfamily::extract::extract_bound,
        custody::metadata::canonicalize_windows_path_key,
        facts_types::{FileRole, LangDialect, PaddedSource},
    };

    const LOCAL: &[u8] = b"schema=1\r\nmode=\"local\"\r\ntarget=\"topic/main\"\r\n";
    #[cfg(unix)]
    const LOCAL_DIGEST: &str = "bfd384d0b9ebdce10bc32ab92716053d91462c58eb81d31e364771716516ccef";
    const BASELINE: &[u8] = b"schema=1\ndetector=\"goodfence/2\"\n";

    fn obs(bytes: &[u8], file_id: u128, mode: u32) -> Observation {
        Observation::Present {
            bytes: bytes.to_vec(),
            identity: FileIdentity {
                volume_id: 1,
                file_id,
                change_time_ns: 2,
                mtime_ns: 3,
                size: bytes.len() as u64,
                mode,
            },
        }
    }

    fn sample_observations() -> [Observation; FILES.len()] {
        [
            obs(LOCAL, 10, 0o100644),
            obs(BASELINE, 11, 0o100755),
            Observation::VerifiedAbsent,
            obs(b"", 13, 0o100644),
        ]
    }

    #[cfg(unix)]
    #[test]
    fn k11_execute_mask_detects_mode_only_drift() {
        use crate::custody::metadata::classify_posix_mode;
        let stored = LocalSnapshot::capture(sample_observations())
            .unwrap()
            .pin()
            .encode()
            .unwrap();
        for mask in 0..=0o777 {
            let mut files = sample_observations();
            if let Observation::Present { identity, .. } = &mut files[0] {
                identity.mode = classify_posix_mode(0o100000 | mask).1;
            }
            let snapshot = LocalSnapshot::capture(files).unwrap();
            let outcome = snapshot.verified(StoredPin::Present(&stored));
            if mask & 0o111 == 0 {
                assert_eq!(outcome.unwrap().digest, LOCAL_DIGEST);
            } else {
                let Err(LocalMismatch::Drift(drift)) = outcome else {
                    panic!("missed execute bit in mode {mask:o}");
                };
                assert_eq!(drift.len(), 1);
                assert_eq!(drift[0].file, FILES[0]);
                assert!(drift[0].expected.starts_with("mode=100644 "));
                assert!(drift[0].actual.starts_with("mode=100755 "));
            }
        }
    }

    #[test]
    fn k11_windows_aliases_converge_only_on_same_volume_and_worktree() {
        let a = r"\\?\Volume{aaaaaaaa-1111-2222-3333-444444444444}\";
        let b = r"\\?\Volume{bbbbbbbb-1111-2222-3333-444444444444}\";
        let slot_name = |path, volume| {
            let key = canonicalize_windows_path_key(path, Some(volume)).unwrap();
            let PinSlotKind::Private { namespace, name } = private_windows_slot(&key).unwrap()
            else {
                panic!("expected private slot");
            };
            assert_eq!(namespace, "pins");
            name
        };
        let linked = slot_name(r"C:\Demo\Linked", a);
        assert_eq!(
            linked,
            "f938e85a122a68f6ed49a482c4225f07338aebe0a5ca2d447cff484c20155212.json"
        );
        assert_eq!(linked, slot_name(r"\\?\X:\demo\LINKED", a));
        assert_ne!(linked, slot_name(r"C:\Demo\Linked", b));
        assert_ne!(linked, slot_name(r"C:\Demo\Main", a));
        assert!(canonicalize_windows_path_key(r"C:\Demo\Linked", None).is_err());
    }

    #[test]
    fn k11_live_and_immutable_comparisons_share_verified_policy() {
        let mut files = sample_observations();
        let config = [LOCAL, b"[size]\nwarn_lines=2\nfail_lines=2\n"].concat();
        files[0] = obs(&config, 10, 0o100644);
        let snapshot = LocalSnapshot::capture(files).unwrap();
        let stored = snapshot.pin().encode().unwrap();
        let policy = snapshot.verified(StoredPin::Present(&stored)).unwrap();

        let path = "src/example.rs";
        let changed = [path.to_owned()].into();
        for lines in [2, 3] {
            let mut after = Scan::empty();
            let mut bytes = b"// line\n".repeat(lines);
            let source =
                PaddedSource::from_vec(path, LangDialect::Rust, FileRole::Production, &mut bytes);
            after.files.push(extract_bound(&source).unwrap());
            let diff = DiffLines {
                changed: &changed,
                added: &BTreeMap::new(),
            };
            let (live, _) = findings::evaluate(
                policy,
                &after,
                "2026-12-19",
                None,
                diff,
                crate::authority::EvalExtras::default(),
                true,
            );
            let result = compare(
                policy,
                policy,
                &Scan::empty(),
                &after,
                &after,
                &changed,
                "2026-12-19",
            )
            .unwrap();
            assert_eq!(live, result.findings);
            assert_eq!(result.mode, "local");
            assert_eq!(
                result.policy_digest,
                "d2d58d925b6798dcd990bc63641fcf936ef5d7fc1876a8987a5330b6cc5aab01"
            );
            assert_eq!(result.ok, lines == 2);
            if lines == 3 {
                assert_eq!(result.hard_fail, 1);
                let finding = &result.findings[0];
                assert_eq!(finding.rule, "goodfence-file-size-limit");
                assert_eq!(finding.file, path);
                assert_eq!(finding.expected, "<= 2 lines");
                assert_eq!(finding.actual, "3 lines");
            }
        }
    }

    #[cfg(all(unix, feature = "failpoints"))]
    #[test]
    fn k11_each_observation_opens_present_docs_and_own_pin_once() {
        use crate::{
            failpoints,
            supervisor::{ChildSpec, run_child_with_deadline},
        };
        use std::{
            fs,
            sync::{
                Arc,
                atomic::{AtomicU32, Ordering},
            },
            time::{Duration, Instant},
        };

        let _guard = failpoints::SERIAL.lock().unwrap();
        let root_tmp = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("gf-k11-fp-{}", std::process::id()));
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        fs::create_dir(&root_tmp).unwrap();
        let _cleanup = Cleanup(root_tmp.clone());

        let main = root_tmp.join("main");
        fs::create_dir(&main).unwrap();
        let run_git = |cwd: &Path, args: &[&str]| {
            let spec = ChildSpec {
                exe: "git".into(),
                args: args.iter().map(|s| s.to_string()).collect(),
                cwd: cwd.to_owned(),
                env_overrides: vec![
                    ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
                    (
                        "GIT_CONFIG_GLOBAL".into(),
                        cwd.join("no-global").to_str().unwrap().into(),
                    ),
                ],
                stdout_limit: 4096,
                stderr_limit: 4096,
            };
            let out =
                run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(15)).unwrap();
            assert_eq!(
                out.exit_code,
                Some(0),
                "{args:?} {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(
            &main,
            &[
                "init",
                "-q",
                "-b",
                "main",
                "--template=",
                "--object-format=sha1",
            ],
        );
        run_git(
            &main,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "seed",
            ],
        );
        run_git(
            &main,
            &["worktree", "add", "-q", "--detach", "../linked", "HEAD"],
        );
        let variants = b"schema=1\n";
        let worktrees = [
            (main.clone(), main.join(".git").join(PIN_FILE)),
            (
                root_tmp.join("linked"),
                main.join(".git/worktrees/linked").join(PIN_FILE),
            ),
        ];
        for (wt, pin) in &worktrees {
            fs::create_dir(wt.join(".goodfence")).unwrap();
            for (name, data) in FILES.into_iter().zip([LOCAL, BASELINE, variants, b""]) {
                fs::write(wt.join(name), data).unwrap();
            }
            let reg = |bytes| FileState::Regular {
                bytes,
                executable: false,
            };
            let stored = LocalPin::snapshot([reg(LOCAL), reg(BASELINE), reg(variants), reg(b"")])
                .encode()
                .unwrap();
            fs::write(pin, stored).unwrap();
        }

        let thread = std::thread::current().id();
        let names = FILES.map(|path| path.rsplit('/').next().unwrap());
        for (wt, _) in &worktrees {
            let mut hooks = Vec::new();
            for name in names.into_iter().chain([PIN_FILE]) {
                let key = format!("open_file:{name}");
                let count = Arc::new(AtomicU32::new(0));
                hooks.push((key.clone(), count.clone()));
                failpoints::install(
                    key,
                    Box::new(move |_| {
                        if thread == std::thread::current().id() {
                            count.fetch_add(1, Ordering::Relaxed);
                        }
                    }),
                );
            }
            let result = Worktree::open(wt).map(|obs| obs.verified().is_ok());
            for (key, _) in &hooks {
                failpoints::clear(key);
            }
            assert!(result.unwrap());
            for (key, count) in &hooks {
                assert_eq!(count.load(Ordering::Relaxed), 1, "{key}");
            }

            // Confirmed absent optional document triggers zero opens.
            fs::remove_file(wt.join(FILES[2])).unwrap();
            let mut hooks = Vec::new();
            for name in names.into_iter().chain([PIN_FILE]) {
                let key = format!("open_file:{name}");
                let count = Arc::new(AtomicU32::new(0));
                hooks.push((key.clone(), name, count.clone()));
                failpoints::install(
                    key,
                    Box::new(move |_| {
                        if thread == std::thread::current().id() {
                            count.fetch_add(1, Ordering::Relaxed);
                        }
                    }),
                );
            }
            let res = Worktree::open(wt);
            for (key, _, _) in &hooks {
                failpoints::clear(key);
            }
            assert!(res.is_ok());
            for (key, name, count) in hooks {
                let expected = u32::from(name != "variants.toml");
                assert_eq!(count.load(Ordering::Relaxed), expected, "{key}");
            }
        }
    }
}
