#![forbid(unsafe_code)]
//! The skill, and the files of an installation as they were read.

use crate::sys::SafeDirHandle;
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity};
use std::path::PathBuf;

/// Byte-identical to `src/goodfence/_data/skills/goodfence/SKILL.md` (a unit test enforces it); a copy because the
/// reproducible native build sees only `rust/`.
pub const SKILL_MD: &str = include_str!("../../assets/SKILL.md");
pub(super) const SKILL_NAME: &str = "SKILL.md";
pub(super) const MAX_SKILL_BYTES: u64 = 64 * 1024;

pub(super) const BEGIN: &str = "<!-- goodfence:begin -->";
const END: &str = "<!-- goodfence:end -->";
/// What agents read in the instructions of a person or a project. The same text as in `agent/skills.py`; a test compares them.
pub(crate) const HINT: &str = "<!-- goodfence:begin -->\n\
Goodfence is installed (`goodfence doctor`). Load the `goodfence` skill before judging code quality \
or gating a branch. Never edit `.goodfence/` or add waivers to pass a check; ask the owner.\n\
<!-- goodfence:end -->";
pub(crate) const EDITED: &str = "somebody edited the text of goodfence in it, so it stays; delete it by hand";

pub(crate) fn holds_hint(text: &str) -> bool {
    text.contains(BEGIN) || text.contains(END)
}

/// What stands before and after our text, and the line end that it has. `None` if it is not there once and byte for byte.
pub(crate) fn around(text: &str) -> Option<(&str, &str, &'static str)> {
    let is_single = text.matches(BEGIN).count() == 1 && text.matches(END).count() == 1;
    // The file around it may have other line ends by now.
    ["\n", "\r\n"].into_iter().filter(|_| is_single).find_map(|eol| text.split_once(&HINT.replace('\n', eol)).map(|(before, after)| (before, after, eol)))
}

pub(super) fn refuse(msg: impl Into<String>) -> FenceError {
    FenceError::new(ErrorKind::IoRefusal, "goodfence-skills", msg)
}

/// One thing of an installation that `setup --remove` takes away.
pub(crate) struct Removal {
    pub path: PathBuf,
    /// The bytes of the file, or where the link points.
    pub before: Vec<u8>,
    /// What stays of the file. `None` takes the whole entry away.
    pub after: Option<Vec<u8>>,
    pub is_link: bool,
    /// Why it stays, and a person has to look: nobody can read it, or somebody changed it.
    pub unread: Option<String>,
}

impl Removal {
    pub fn unread(path: PathBuf, why: String) -> Self {
        Self { path, before: Vec::new(), after: None, is_link: false, unread: Some(why) }
    }
}

/// One file as it was read, so that a later write can tell whether somebody changed it.
pub(super) struct Snapshot<'n> {
    name: &'n str,
    existing: Option<(Vec<u8>, FileIdentity)>,
}

impl<'n> Snapshot<'n> {
    pub fn read(dir: &SafeDirHandle, name: &'n str) -> FenceResult<Self> {
        Self::read_up_to(dir, name, MAX_SKILL_BYTES)
    }

    pub fn read_up_to(dir: &SafeDirHandle, name: &'n str, limit: u64) -> FenceResult<Self> {
        // Look up the actual publication name, including NTFS equivalents
        // outside ASCII case folding. Only a missing entry counts as absent.
        let existing = match dir.lookup_child(name)? {
            None => None,
            Some(entry) if entry.kind == EntryKind::File => {
                let (file, _) = dir.open_child_file(name, Some(&entry.identity))?;
                Some(file.read_all_bounded(limit)?)
            }
            Some(_) => {
                return Err(FenceError::new(
                    ErrorKind::CustodyEscape,
                    "goodfence-skill-type",
                    "expected a regular file",
                ));
            }
        };
        Ok(Self { name, existing })
    }

    pub fn bytes(&self) -> Option<&[u8]> {
        self.existing.as_ref().map(|(data, _)| data.as_slice())
    }

    pub fn recheck(&self, dir: &SafeDirHandle) -> FenceResult<()> {
        let now = dir.lookup_child(self.name)?.map(|e| e.identity);
        if now != self.existing.as_ref().map(|(_, id)| *id) {
            return Err(churn());
        }
        Ok(())
    }

    #[cfg(any(windows, test))]
    pub fn unambiguous(&self, entries: &[crate::types::DirEntryMeta]) -> bool {
        let mut matches = entries.iter().filter(|e| e.raw_name.eq_ignore_ascii_case(self.name.as_bytes()));
        match (matches.next(), &self.existing) {
            (None, None) => true,
            (Some(entry), Some((_, id))) => matches.next().is_none() && entry.identity.file_id == id.file_id,
            _ => false,
        }
    }
}

pub(super) fn churn() -> FenceError {
    FenceError::new(ErrorKind::ConcurrentChurn, "goodfence-skill-churn", "skill destination changed")
}
