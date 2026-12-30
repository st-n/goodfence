#![forbid(unsafe_code)]
use super::*;
use gix_index::{State, entry::{Flags, Stat}};

const NO_INDEX: [u8; 32] = [0; 32];

pub(crate) struct Index {
    pub files: Tree,
    stats: BTreeMap<String, Stat>,
    pub identity: FileIdentity,
    pub digest: [u8; 32],
    /// `git add -N` records the empty blob without writing it.
    pub added_later: bool,
    /// Files that Git does not look for on disk. What is there all the same counts from there.
    pub left_out: BTreeSet<String>,
    /// The ignore files among them. Git reads them from here.
    pub rules: BTreeMap<String, Vec<u8>>,
    /// Git writes links as plain files with their target here (`core.symlinks`).
    pub plain_links: bool,
    /// Folders of which a sparse index holds one row for everything below.
    folders: Vec<(String, Id)>,
    live: bool,
}

struct Row {
    path: Vec<u8>,
    mode: u32,
    id: Id,
    flags: Flags,
    stat: Stat,
}

const RESET: &str = "delete it and run `git reset`, which writes a new one and keeps your files";

fn decode(data: &[u8], hash: Hash) -> Result<(State, Vec<Row>)> {
    check(data.len() >= 12)?;
    if u32::from_be_bytes(data[8..12].try_into().unwrap()) > 100_000 {
        return Err(undecided("Git tracks more than 100,000 files here, which is the limit"));
    }
    let options = gix_index::decode::Options {
        thread_limit: Some(1),
        alloc_limit_bytes: Some(MAX),
        ..Default::default()
    };
    let (state, _) = State::from_bytes(data, std::time::UNIX_EPOCH.into(), hash, options).map_err(|_| invalid())?;
    let row = |e: &gix_index::Entry| {
        Row { path: e.path(&state).to_vec(), mode: e.mode.bits(), id: e.id, flags: e.flags, stat: e.stat }
    };
    let rows = state.entries().iter().map(row).collect();
    Ok((state, rows))
}

/// Joins a split index: `own` begins with the new versions of entries in `shared`, without names, and adds others.
fn join(mut shared: Vec<Row>, own: Vec<Row>, changes: &gix_index::extension::link::Bitmaps) -> Result<Vec<Row>> {
    let mut own = own.into_iter().peekable();
    let mut replace = |at: usize| {
        let (old, new) = (shared.get_mut(at)?, own.next_if(|row| row.path.is_empty())?);
        *old = Row { path: std::mem::take(&mut old.path), ..new };
        Some(())
    };
    changes.replace.for_each_set_bit(&mut replace).ok_or_else(invalid)?;
    let mut gone = BTreeSet::new();
    changes.delete.for_each_set_bit(|at| {
        gone.insert(at);
        (at < shared.len()).then_some(())
    }).ok_or_else(invalid)?;
    let kept = shared.into_iter().enumerate().filter(|(at, _)| !gone.contains(at)).map(|(_, row)| row);
    Ok(kept.chain(own).collect())
}

impl Index {
    /// A new repository has no index before the first `git add`.
    pub fn empty(dir: &Dir) -> Result<Self> {
        Ok(Self {
            files: Tree::new(),
            stats: BTreeMap::new(),
            identity: dir.dir_identity()?,
            digest: NO_INDEX,
            added_later: false,
            plain_links: false,
            left_out: BTreeSet::new(),
            rules: BTreeMap::new(),
            folders: Vec::new(),
            live: true,
        })
    }

    /// A live check decides from the files on disk. It only needs to know which paths Git tracks, so it accepts an
    /// open conflict, `git add -N`, `assume unchanged` and a sparse checkout, without their stat data. It also reads
    /// beside a lock: Git replaces the index as a whole. A lease accepts none of them.
    pub fn load(dir: &Dir, hash: Hash, live: bool) -> Result<Self> {
        Self::read(dir, hash, live).about(|| "`.git/index`".into(), RESET)
    }

    fn read(dir: &Dir, hash: Hash, live: bool) -> Result<Self> {
        if !live && entry(dir, "index.lock")?.is_some() {
            return Err(churn());
        }
        let (data, identity) = read(dir, "index", None, 128 << 20)?;
        // With `index.skipHash`, Git writes zeros instead of the checksum.
        let unhashed = live && data.len() > 32 && data[data.len() - hash.len_in_bytes()..].iter().all(|&b| b == 0);
        if !unhashed {
            checked(&data, hash)?;
        }
        let (state, mut rows) = decode(&data, hash)?;
        // As in Git, a link to nothing says that this index is whole.
        if let Some(link) = state.link().filter(|link| !live || !link.shared_index_checksum.is_null()) {
            if !live {
                return Err(undecided("the Git index is split: run `git update-index --no-split-index`"));
            }
            let name = format!("sharedindex.{}", link.shared_index_checksum);
            let shared = || {
                let (data, _) = read(dir, &name, None, 128 << 20)?;
                check(data.ends_with(link.shared_index_checksum.as_slice()))?;
                checked(&data, hash)?;
                let (state, rows) = decode(&data, hash)?;
                state.verify_entries().map_err(|_| invalid())?;
                Ok(rows)
            };
            let way = "delete `.git/index` and run `git reset`, which writes a new one and keeps your files";
            let shared = shared().about(|| format!("`.git/{name}`"), way)?;
            rows = match &link.bitmaps {
                Some(changes) => join(shared, rows, changes)?,
                None => shared,
            };
            check(rows.len() <= 100_000)?;
        } else {
            state.verify_entries().map_err(|_| invalid())?;
        }
        let mut index = Self {
            files: Tree::new(),
            stats: BTreeMap::new(),
            identity,
            digest: *blake3::hash(&data).as_bytes(),
            added_later: false,
            plain_links: false,
            left_out: BTreeSet::new(),
            rules: BTreeMap::new(),
            folders: Vec::new(),
            live,
        };
        rows.into_iter().try_for_each(|row| index.add(row))?;
        index.check_names()?;
        Ok(index)
    }

    fn check_names(&self) -> Result<()> {
        let names = self.files.keys().map(String::as_str);
        if self.live { custody::paths::unportable(names.filter(|path| !is_odd(path))).map(drop) } else { custody::paths::validate_paths(names) }
    }

    fn add(&mut self, row: Row) -> Result<()> {
        let live = self.live;
        let path = if live { shown(&row.path).into_owned() } else { utf(&row.path)?.to_owned() };
        let left_out = row.flags.contains(Flags::SKIP_WORKTREE);
        if left_out && !live {
            return Err(undecided("a sparse checkout leaves out files: run `git sparse-checkout disable`"));
        }
        if row.mode == 0o040000 {
            check(left_out && path.ends_with('/'))?;
            self.folders.push((path, row.id));
            return Ok(());
        }
        let leaf = Leaf::new(row.mode, row.id)?;
        let stage = row.flags.bits() >> 12 & 3;
        let later = row.flags.contains(Flags::INTENT_TO_ADD);
        let assumed = row.flags.contains(Flags::ASSUME_VALID);
        if (stage != 0 || later) && (!live || path.starts_with(".goodfence/")) {
            let state = if stage != 0 { "has an open merge conflict" } else { "is only marked with `git add -N`" };
            return Err(undecided(format!("`{path}` {state}: run `git add` when it is ready")));
        }
        if assumed && !live {
            return Err(undecided(format!("Git ignores edits in `{path}`: run `git update-index --no-assume-unchanged`")));
        }
        check(later || left_out || !row.flags.contains(Flags::EXTENDED))?;
        self.added_later |= later;
        if stage != 0 {
            // Stage 2 is the own side.
            if stage == 2 || !self.files.contains_key(&path) {
                self.files.insert(path, leaf);
            }
            return Ok(());
        }
        if left_out {
            self.left_out.insert(path.clone());
        } else if !later && !assumed {
            self.stats.insert(path.clone(), row.stat);
        }
        check(self.files.insert(path, leaf).is_none())
    }

    /// Adds what a sparse index does not list itself.
    pub fn expand(&mut self, db: &pack::Database) -> Result<()> {
        let mut batch = db.batch();
        let folders = std::mem::take(&mut self.folders);
        let is_sparse = !folders.is_empty();
        for (folder, id) in folders {
            for (path, leaf) in status::tree_at(&mut batch, id)? {
                let path = format!("{folder}{path}");
                self.left_out.insert(path.clone());
                check(self.files.insert(path, leaf).is_none()).about(|| "`.git/index`".into(), RESET)?;
            }
        }
        for path in self.left_out.iter().filter(|p| p.rsplit('/').next() == Some(".gitignore")) {
            let leaf = &self.files[path];
            if leaf.mode != 0o120000 {
                let id = Id::from_hex(leaf.oid.as_bytes()).map_err(|_| invalid())?;
                self.rules.insert(path.clone(), batch.get(id, Kind::Blob)?);
            }
        }
        if is_sparse { self.check_names() } else { Ok(()) }
    }

    pub fn verify_unchanged(&self, dir: &Dir) -> Result<()> {
        if self.digest == NO_INDEX {
            return if entry(dir, "index")?.is_none() { Ok(()) } else { Err(churn()) };
        }
        if !self.live && entry(dir, "index.lock")?.is_some() {
            return Err(churn());
        }
        let same = read(dir, "index", Some(&self.identity), 128 << 20)
            .and_then(|(data, _)| check(blake3::hash(&data).as_bytes() == &self.digest));
        same.map_err(|_| churn()).about(|| "`.git/index`".into(), RESET)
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
