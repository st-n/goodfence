#![forbid(unsafe_code)]
use super::*;
use gix_index::entry::{Flags, Stat};

pub(crate) struct Index {
    pub files: Tree,
    stats: BTreeMap<String, Stat>,
    pub identity: FileIdentity,
    pub digest: [u8; 32],
}

impl Index {
    pub fn load(dir: &Dir, hash: Hash) -> Result<Self> {
        if entry(dir, "index.lock")?.is_some() {
            return Err(churn());
        }
        let (data, identity) = read(dir, "index", None, 128 << 20)?;
        let body = checked(&data, hash)?;
        check(body.len() >= 12 && u32::from_be_bytes(body[8..12].try_into().unwrap()) <= 100_000)?;
        let options = gix_index::decode::Options {
            thread_limit: Some(1),
            alloc_limit_bytes: Some(MAX),
            ..Default::default()
        };
        let (state, _) = gix_index::State::from_bytes(&data, std::time::UNIX_EPOCH.into(), hash, options)
            .map_err(|_| invalid())?;
        check(!state.is_sparse() && state.link().is_none())?;
        state.verify_entries().map_err(|_| invalid())?;
        let mut files = Tree::new();
        let mut stats = BTreeMap::new();
        for e in state.entries() {
            check(!e.flags.intersects(
                Flags::ASSUME_VALID
                    | Flags::EXTENDED
                    | Flags::SKIP_WORKTREE
                    | Flags::INTENT_TO_ADD
                    | Flags::STAGE_MASK,
            ))?;
            let path = utf(e.path(&state))?.to_owned();
            let leaf = Leaf::new(e.mode.bits(), e.id)?;
            check(files.insert(path.clone(), leaf).is_none())?;
            stats.insert(path, e.stat);
        }
        custody::validate_tree_paths(&files.keys().cloned().collect::<Vec<_>>())?;
        Ok(Self {
            files,
            stats,
            identity,
            digest: *blake3::hash(&data).as_bytes(),
        })
    }

    pub fn verify_unchanged(&self, dir: &Dir) -> Result<()> {
        if entry(dir, "index.lock")?.is_some() {
            return Err(churn());
        }
        let (data, identity) = read(dir, "index", Some(&self.identity), 128 << 20)?;
        if identity != self.identity || blake3::hash(&data).as_bytes() != &self.digest {
            return Err(churn());
        }
        Ok(())
    }

    // A size/mtime match alone cannot distinguish an equal-length edit
    // followed by restoring mtime. Lease hits additionally require a witness.
    pub fn unchanged(&self, path: &str, id: FileIdentity) -> bool {
        self.stable(path, id) && id.change_time_ns < self.identity.mtime_ns && {
            #[cfg(unix)]
            {
                let s = &self.stats[path];
                let change = i128::from(s.ctime.secs) * 1_000_000_000 + i128::from(s.ctime.nsecs);
                change == id.change_time_ns && s.ino == id.file_id as u32 && s.dev == id.volume_id as u32
            }
            #[cfg(windows)]
            {
                // Git for Windows stores creation time in ctime. Later NTFS
                // metadata changes require a matching witness or a live read.
                id.change_time_ns <= id.mtime_ns
            }
        }
    }

    pub fn stable(&self, path: &str, id: FileIdentity) -> bool {
        self.stats.get(path).is_some_and(|s| {
            let time = i128::from(s.mtime.secs) * 1_000_000_000 + i128::from(s.mtime.nsecs);
            time > 0
                && time == id.mtime_ns
                && time < self.identity.mtime_ns
                && u64::from(s.size) == id.size
                && id.change_time_ns != 0
        })
    }
}
