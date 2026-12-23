#![forbid(unsafe_code)]
use super::*;
use super::raw::{BareCr, Raw};
use crate::lease::witness::Witness;
use admin::{Admin, config_error};
use gix_attributes::{
    Search,
    glob::pattern::Case,
    search::{MetadataCollection, Outcome},
};
use index::Index;
use pack::Database;
use sha2::{Digest, Sha256};

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct View {
    pub base: Tree,
    pub index: Tree,
    pub work: Tree,
    pub raw: BTreeMap<String, Raw>,
    pub base_id: String,
    pub head_id: String,
    pub index_digest: [u8; 32],
    pub controls: [u8; 32],
}

pub(crate) fn tree(db: &Database, commit: Id) -> Result<Tree> {
    let mut db = db.batch();
    let data = db.get(commit, Kind::Commit)?;
    let root = gix_object::CommitRefIter::from_bytes(&data, commit.kind())
        .tree_id()
        .map_err(|_| invalid())?;
    let mut pending = vec![(String::new(), root)];
    let mut result = Tree::new();
    let mut count = 0;
    while let Some((prefix, id)) = pending.pop() {
        let data = db.get(id, Kind::Tree)?;
        let mut names = Vec::new();
        for item in gix_object::TreeRefIter::from_bytes(&data, id.kind()) {
            let e = item.map_err(|_| invalid())?;
            let name = utf(e.filename)?;
            count += 1;
            check(count <= 200_000)?;
            names.push(name);
            let path = format!("{prefix}{name}");
            check(path.len() <= 4096)?;
            if e.mode.is_tree() {
                pending.push((format!("{path}/"), e.oid.to_owned()));
            } else {
                result.insert(path, Leaf::new(e.mode.value().into(), e.oid.to_owned())?);
            }
        }
        custody::paths::validate_siblings(names)?;
    }
    // Each complete sibling set above was checked, including empty
    // directories. A tree component cannot contain a separator, and we
    // reject duplicate entries even when one is a directory.
    Ok(result)
}

type Controls = BTreeMap<String, Vec<u8>>;
type Files = BTreeMap<String, FileIdentity>;

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn attrs(db: &Database, files: &Tree, hash: Hash) -> Result<Controls> {
    let mut db = db.batch();
    files
        .iter()
        .filter(|(p, _)| basename(p) == ".gitattributes")
        .map(|(path, e)| {
            let data = db.get(oid(e.oid.as_bytes(), hash)?, Kind::Blob)?;
            check(data.len() <= 1 << 20)?;
            Ok((path.clone(), data))
        })
        .collect()
}

fn monitored(path: &str) -> bool {
    let lower = path.to_lowercase();
    let file = basename(&lower);
    lower.starts_with(".goodfence/")
        || matches!(
            file,
            "cargo.toml" | "cargo.lock" | "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "uv.lock"
        )
        || file.rsplit_once('.').is_some_and(|(_, ext)| {
            matches!(
                ext,
                "py" | "rs"
                    | "c"
                    | "cc"
                    | "cpp"
                    | "cxx"
                    | "h"
                    | "hh"
                    | "hpp"
                    | "cs"
                    | "swift"
                    | "kt"
                    | "kts"
                    | "js"
                    | "jsx"
                    | "ts"
                    | "tsx"
                    | "mjs"
                    | "cjs"
                    | "mts"
                    | "cts"
                    | "wgsl"
                    | "wesl"
                    | "hlsl"
                    | "hlsli"
                    | "ush"
                    | "usf"
                    | "fxh"
                    | "cginc"
                    | "compute"
                    | "gdshader"
                    | "gdshaderinc"
                    | "sh"
                    | "bash"
                    | "ps1"
                    | "psm1"
                    | "psd1"
            )
        })
}

#[test]
fn monitors_script_and_manifest_attributes() {
    for ext in ["sh", "bash", "ps1", "psm1", "psd1"] {
        let path = format!("src/app.{ext}");
        assert!(monitored(&path) && monitored(&path.to_uppercase()));
    }
    assert!(!monitored("assets/art.png"));
}

struct Attributes(Search, MetadataCollection, bool);

impl Attributes {
    fn new(controls: &Controls, info: &[u8]) -> Result<Self> {
        let mut metadata = MetadataCollection::default();
        let mut search = Search::default();
        if controls.is_empty() && info.is_empty() {
            return Ok(Self(search, metadata, false));
        }
        search
            .add_patterns_buffer(
                b"[attr]binary -diff -merge -text",
                "builtin".into(),
                None,
                &mut metadata,
                true,
            )
            .map_err(|_| config_error())?;
        let mut attr_files: Vec<(&str, &[u8])> = controls
            .iter()
            .filter(|(p, _)| basename(p) == ".gitattributes")
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        attr_files.sort_by_key(|&(p, _)| (p.bytes().filter(|&b| b == b'/').count(), p));
        for (path, bytes) in attr_files.into_iter().chain([("attributes", info)]) {
            for row in gix_attributes::parse(bytes) {
                row.map_err(|_| config_error())?;
            }
            search
                .add_patterns_buffer(
                    bytes,
                    path.into(),
                    Some(Path::new("")),
                    &mut metadata,
                    !path.contains('/'),
                )
                .map_err(|_| config_error())?;
        }
        Ok(Self(search, metadata, true))
    }

    fn rules(&self, path: &str, case: Case, autocrlf: bool) -> Result<Transform> {
        self.effective(path, case, autocrlf, false)
    }

    fn effective(&self, path: &str, case: Case, autocrlf: bool, audit: bool) -> Result<Transform> {
        if !self.2 {
            return Ok(Transform {
                auto: autocrlf,
                ..Default::default()
            });
        }
        let mut out = Outcome::default();
        out.initialize(&self.1);
        self.0
            .pattern_matching_relative_path(path.into(), case, Some(false), &mut out);
        let mut rule = Transform {
            auto: autocrlf,
            ..Default::default()
        };
        for m in out.iter() {
            match m.assignment.to_string().as_str() {
                s if audit && !matches!(s.split('=').next(), Some("filter" | "working-tree-encoding")) => (),
                "text" | "crlf" | "crlf=input" => rule.text = true,
                "-text" | "-crlf" => rule.binary = true,
                "text=auto" => rule.auto = true,
                "eol=lf" | "eol=crlf" => rule.eol = true,
                "filter=lfs" if !monitored(path) => rule.lfs = true,
                s if s.starts_with("merge=")
                    && !matches!(s, "merge=text" | "merge=binary" | "merge=union") =>
                {
                    return Err(config_error());
                }
                s if s.starts_with("filter=")
                    || s.starts_with("working-tree-encoding=")
                    || matches!(s, "filter" | "working-tree-encoding" | "ident") =>
                {
                    return Err(config_error());
                }
                _ => (),
            }
        }
        Ok(rule)
    }
}

pub(crate) fn audit(admin: &Admin, db: &Database, files: &Tree) -> Result<()> {
    let attributes = Attributes::new(&attrs(db, files, admin.cfg.hash)?, &admin.info_attrs)?;
    let case = if admin.cfg.case_fold {
        Case::Fold
    } else {
        Case::Sensitive
    };
    for path in files.keys().filter(|p| monitored(p)) {
        attributes.effective(path, case, false, true)?;
    }
    Ok(())
}

#[derive(Default)]
struct Transform {
    auto: bool,
    text: bool,
    binary: bool,
    eol: bool,
    lfs: bool,
}

fn binary(bytes: &[u8]) -> bool {
    let mut nonprint = 0;
    for (i, &v) in bytes.iter().enumerate() {
        if v == 0 || (v == 13 && bytes.get(i + 1) != Some(&10)) {
            return true;
        }
        if matches!(v,1..=7|11|14..=26|28..=31|127) {
            nonprint += 1;
        }
    }
    nonprint * 129 > bytes.len()
}

impl Transform {
    fn key(&self, filemode: bool) -> [u8; 32] {
        // Changing an unrelated index entry must not invalidate every verified file.
        *blake3::hash(&[self.auto, self.text, self.binary, self.eol, self.lfs, filemode].map(u8::from))
            .as_bytes()
    }

    fn clean(&self, bytes: &[u8], existing: impl FnOnce() -> Result<Vec<u8>>) -> Result<Vec<u8>> {
        if self.lfs && !bytes.is_empty() {
            let prefix = "version https://git-lfs.github.com/spec/v1\n";
            if bytes.len() < 1024 && bytes.starts_with(prefix.as_bytes()) {
                return Ok(bytes.to_vec());
            }
            return Ok(format!(
                "{prefix}oid sha256:{}\nsize {}\n",
                blake3::Hash::from(<[u8; 32]>::from(Sha256::digest(bytes))),
                bytes.len()
            )
            .into_bytes());
        }
        if !self.binary && (self.auto || self.text || self.eol) && bytes.windows(2).any(|p| p == b"\r\n") {
            if self.auto && !self.text && (binary(bytes) || existing()?.windows(2).any(|p| p == b"\r\n")) {
                return Ok(bytes.to_vec());
            }
            return Ok(bytes
                .iter()
                .enumerate()
                .filter_map(|(i, &b)| (b != 13 || bytes.get(i + 1) != Some(&10)).then_some(b))
                .collect());
        }
        Ok(bytes.to_vec())
    }
}

struct Walk {
    control_ids: Files,
    files: Files,
    controls: Controls,
    links: Tree,
    symlinks: BTreeMap<String, String>,
}

fn walk(a: &Admin, idx: &Index, cache: &mut Witness, previous: Option<&Walk>, case: Case) -> Result<Walk> {
    let mut ignores = gix_ignore::Search::default();
    ignores
        .add_patterns_buffer(&a.excludes, "exclude", None, Default::default())
        .map_err(|_| config_error())?;
    // Unvisited siblings hold names only. Open handles are bounded by depth.
    let mut stack = Vec::new();
    let mut current = (None, String::new(), false);
    #[cfg(windows)]
    let mut buffer = Box::new([0u64; 8192]);
    let mut files = Files::new();
    let mut controls = Controls::new();
    let mut control_ids = Files::new();
    let mut links = Tree::new();
    let mut symlinks = BTreeMap::new();
    let mut total = 0;
    'walk: loop {
        let (owned, prefix, excluded) = current;
        let dir = owned.as_ref().unwrap_or(&a.root);
        let mut children = Vec::new();
        #[cfg(windows)]
        let entries = dir.read_dir_entries_with_buf(&mut buffer)?;
        #[cfg(unix)]
        let entries = dir.read_dir_entries()?;
        let siblings = entries
            .iter()
            .map(|e| utf(&e.raw_name))
            .filter(|s| !matches!(s, Ok(".git")))
            .collect::<Result<Vec<_>>>()?;
        custody::paths::validate_siblings(siblings)?;
        total += entries.len();
        check(total <= 250_000 && prefix.len() <= 4096)?;
        for name in [".gitignore", ".gitattributes"] {
            if let Some(meta) = entries.iter().find(|e| e.raw_name == name.as_bytes()) {
                let path = format!("{prefix}{name}");
                check(meta.kind == EntryKind::File)?;
                let bytes = if let Some(prev) = previous {
                    prev.controls.get(&path).ok_or_else(churn)?.clone()
                } else {
                    cache.control(dir, &path, meta.identity, idx.stable(&path, meta.identity))?
                };
                if name == ".gitignore" && !excluded {
                    ignores
                        .add_patterns_buffer(&bytes, &path, Some(Path::new("")), Default::default())
                        .map_err(|_| config_error())?;
                }
                control_ids.insert(path.clone(), meta.identity);
                controls.insert(path, bytes);
            }
        }
        for e in entries {
            let name = utf(&e.raw_name)?;
            if name == ".git" {
                check(prefix.is_empty())?;
                continue;
            }
            let path = format!("{prefix}{name}");
            let directory = e.kind == EntryKind::Dir;
            let ignored = excluded
                || ignores
                    .pattern_matching_relative_path(path.as_str().into(), Some(directory), case)
                    .is_some_and(|m| !m.pattern.is_negative());
            let tracked = idx.files.get(&path);
            if directory {
                if let Some(link) = tracked.filter(|l| l.mode == LINK) {
                    links.insert(path.clone(), a.submodule(&path, link)?);
                    files.insert(path, e.identity);
                    continue;
                }
                let sub = format!("{path}/");
                if !ignored
                    || idx
                        .files
                        .range(sub.clone()..)
                        .next()
                        .is_some_and(|(k, _)| k.starts_with(&sub))
                {
                    children.push((name.to_owned(), sub, ignored));
                }
            } else if !ignored || tracked.is_some() {
                match e.kind {
                    EntryKind::File => {}
                    EntryKind::Symlink => {
                        let target = dir.readlink_child(name)?;
                        check(dir.stat_child(name)?.identity == e.identity)?;
                        let target = target.into_os_string().into_string().map_err(|_| invalid())?;
                        custody::paths::reject_absolute_link(&target)?;
                        symlinks.insert(path.clone(), target);
                    }
                    _ => return Err(invalid()),
                }
                files.insert(path, e.identity);
            }
        }
        let keep = if stack.len() < 64 { owned } else { None };
        stack.push((keep, children));
        while !stack.is_empty() {
            let depth = stack.len();
            let (parent, pending) = stack.last_mut().unwrap();
            if let Some((name, sub, ignored)) = pending.pop() {
                let child = match parent.as_ref() {
                    Some(p) => p.open_child_dir(&name)?,
                    None if depth == 1 => a.root.open_child_dir(&name)?,
                    None => descend(&a.root, sub.trim_end_matches('/'))?,
                };
                current = (Some(child), sub, ignored);
                continue 'walk;
            }
            stack.pop();
        }
        break;
    }
    // Each component and folded sibling set (including ignored names)
    // was checked at enumeration, before descent.
    // Only accept links to regular files observed by the same no-follow walk.
    // Leading '..' may climb within the checkout, never past its root.
    for (path, target) in &symlinks {
        let mut parent = Path::new(path).parent().ok_or_else(invalid)?;
        let mut tail = target.as_str();
        while let Some((first, rest)) = tail.split_once('/') {
            match first {
                "." => {}
                ".." => parent = parent.parent().ok_or_else(invalid)?,
                _ => break,
            }
            tail = rest;
        }
        for part in tail.split('/') {
            custody::validate_repo_path_component(part)?;
        }
        let resolved = if parent.as_os_str().is_empty() {
            tail.to_owned()
        } else {
            format!("{}/{tail}", parent.to_str().ok_or_else(invalid)?)
        };
        check(
            files
                .get(&resolved)
                .is_some_and(|id| matches!(id.mode, 0o100644 | 0o100755)),
        )?;
    }
    Ok(Walk {
        files,
        control_ids,
        controls,
        links,
        symlinks,
    })
}

// Only live advisory checks can defer clean reads. The consumer must
// resolve every deferred OID (or read its pinned file) before walk two.
pub(crate) struct Live {
    pub keep: fn(&str) -> bool,
    pub bytes: BTreeMap<String, Vec<u8>>,
    pub pack_first: bool,
}

pub(crate) fn scan(a: &Admin, spec: &str, cache: &mut Witness, lease_id: FileIdentity) -> Result<View> {
    let db = Database::load(&a.common, a.cfg.hash)?;
    scan_with(a, &db, spec, cache, lease_id, None, |_, _, _| Ok(())).map(|(view, _)| view)
}

pub(crate) fn scan_with<T>(
    a: &Admin,
    db: &Database,
    spec: &str,
    cache: &mut Witness,
    lease_id: FileIdentity,
    mut live: Option<Live>,
    consume: impl FnOnce(&View, &BTreeMap<String, FileIdentity>, Option<Live>) -> Result<T>,
) -> Result<(View, T)> {
    let hash = a.cfg.hash;
    let case = if a.cfg.case_fold {
        Case::Fold
    } else {
        Case::Sensitive
    };
    let head = a.resolve("HEAD")?;
    let base_ref = a.try_resolve(spec)?.ok_or_else(|| {
        let message = match (live.as_ref(), spec) {
            (None, _) => return invalid(),
            (_, admin::ORIGIN_HEAD) => "cannot determine protected target ref: pass `--target <ref>`, \
                set `target` in `.goodfence/config.toml`, or configure `refs/remotes/origin/HEAD` \
                (refusing unsafe HEAD~1/@{upstream} fallback)",
            _ => "ambiguous or missing target",
        };
        FenceError::new(ErrorKind::UnsafeConfig, "goodfence-target-missing", message)
    })?;
    let mut idx = Index::load(&a.git, hash)?;
    let base_id = if spec == "HEAD" || spec.bytes().all(|c| c.is_ascii_hexdigit()) {
        base_ref.oid
    } else {
        db.peel(base_ref.oid)?
    };
    let base = tree(db, base_id)?;
    if head.oid != base_id {
        tree(db, head.oid)?;
    }
    let before = attrs(db, &base, hash)?;
    let old = Attributes::new(&before, &a.info_attrs)?;
    let mut staged = attrs(db, &idx.files, hash)?;
    let cached = (before != staged)
        .then(|| Attributes::new(&staged, &a.info_attrs))
        .transpose()?;
    let mut drift = false;
    let walk1 = walk(a, &idx, cache, None, case)?;
    let mut h = blake3::Hasher::new();
    for bytes in [&a.config_digest[..], &a.info_attrs, &a.excludes] {
        frame(&mut h, bytes);
    }
    for (path, data) in &walk1.controls {
        frame(&mut h, path.as_bytes());
        frame(&mut h, data);
        if basename(path) == ".gitattributes" {
            drift |= staged.get(path) != Some(data);
            staged.insert(path.clone(), data.clone());
        }
    }
    let controls = *h.finalize().as_bytes();

    let active = drift
        .then(|| Attributes::new(&staged, &a.info_attrs))
        .transpose()?;
    let mut retained = 0usize;
    let mut batch = db.batch();
    let mut work = walk1.links.clone();
    let mut raw = BTreeMap::new();
    let paths: BTreeSet<_> = base
        .keys()
        .chain(idx.files.keys())
        .chain(walk1.files.keys())
        .collect();
    for path in paths {
        let mut rules = old.rules(path, case, a.cfg.autocrlf)?;
        for attrs in [cached.as_ref(), active.as_ref()].into_iter().flatten() {
            rules = attrs.rules(path, case, a.cfg.autocrlf)?;
        }
        let Some(&id) = walk1.files.get(path) else {
            continue;
        };
        check((lease_id.volume_id, lease_id.file_id) != (id.volume_id, id.file_id))?;
        let transform = rules.key(a.cfg.filemode);
        if work.contains_key(path) {
            continue;
        }
        if let Some(target) = walk1.symlinks.get(path) {
            let bytes = target.as_bytes();
            let oid = gix_object::compute_hash(hash, Kind::Blob, bytes).map_err(|_| invalid())?;
            work.insert(path.clone(), Leaf::new(0o120000, oid)?);
            raw.insert(path.clone(), Raw { digest: *blake3::hash(bytes).as_bytes(), bare_cr: BareCr::Unknown });
            continue;
        }
        let indexed = idx.files.get(path);
        let policy = path.starts_with(".goodfence/");
        if idx.stable(path, id)
            && let Some(e) = indexed
            && (!policy || live.is_none())
            && let Some((leaf, hit)) = cache.hit(path, id, transform, e)
        {
            work.insert(path.clone(), leaf);
            raw.insert(path.clone(), hit);
            continue;
        }
        if live
            .as_ref()
            .is_some_and(|l| l.pack_first || walk1.files.len() > 5000)
            && !policy
            && !drift
            && !rules.lfs
            && !walk1.controls.contains_key(path)
            && let Some(e) = indexed
            && matches!(e.mode, 0o100644 | 0o100755)
            && (!a.cfg.filemode || e.mode == id.mode)
            && idx.unchanged(path, id)
        {
            work.insert(path.clone(), e.clone());
            continue;
        }
        #[cfg(feature = "failpoints")]
        if live.is_some() && !policy && !walk1.controls.contains_key(path) {
            crate::failpoints::hit("fact_disk_read");
        }
        let control = walk1.controls.get(path);
        let contents = match control {
            Some(bytes) => bytes.clone(),
            None => cache.open(&a.root, path, id, MAX as u64)?,
        };
        let bytes = &contents;
        let clean = rules.clean(bytes, || match indexed {
            Some(e) => batch.get(oid(e.oid.as_bytes(), hash)?, Kind::Blob),
            None => Ok(Vec::new()),
        })?;
        let mode = if a.cfg.filemode {
            id.mode
        } else {
            indexed
                .filter(|l| l.mode == 0o100755)
                .map_or(0o100644, |l| l.mode)
        };
        let leaf = Leaf::new(
            mode,
            gix_object::compute_hash(hash, Kind::Blob, &clean).map_err(|_| invalid())?,
        )?;
        let hit = Raw { digest: *blake3::hash(bytes).as_bytes(), bare_cr: BareCr::of(bytes) };
        if let Some(l) = &mut live
            && (l.keep)(path)
        {
            retained += contents.len();
            check(retained <= 1 << 30)?;
            l.bytes.insert(path.clone(), contents);
        }
        if indexed == Some(&leaf) && (!policy || live.is_none()) {
            cache.record(path, id, transform, leaf.clone(), hit, control.cloned());
        }
        work.insert(path.clone(), leaf);
        raw.insert(path.clone(), hit);
    }
    let view = View {
        base,
        index: std::mem::take(&mut idx.files),
        work,
        raw,
        base_id: base_id.to_string(),
        head_id: head.oid.to_string(),
        index_digest: idx.digest,
        controls,
    };
    let result = consume(&view, &walk1.files, live)?;
    idx.files = view.index;
    crate::failpoints::hit("lease_recheck");
    let fresh = Admin::open(&a.path)?;
    let walk2 = walk(&fresh, &idx, cache, Some(&walk1), case)?;
    idx.verify_unchanged(&fresh.git)?;
    db.recheck(&fresh.common)?;
    if fresh.forbidden != a.forbidden
        || fresh.config_digest != a.config_digest
        || fresh.info_attrs != a.info_attrs
        || fresh.excludes != a.excludes
        || fresh.resolve("HEAD")? != head
        || fresh.resolve(spec)? != base_ref
        || walk2.control_ids != walk1.control_ids
        || walk2.files != walk1.files
        || walk2.links != walk1.links
        || walk2.symlinks != walk1.symlinks
    {
        return Err(churn());
    }
    Ok((
        View {
            index: idx.files,
            ..view
        },
        result,
    ))
}
