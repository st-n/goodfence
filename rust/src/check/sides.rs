//! What the languages, the engines and the law get to see of the two compared states. Every byte still has to match the
//! digest that the snapshot recorded.
use super::{extra_skips::{ExtraSource, is_obeyed}, objects::{Snapshot, monitored}, report::Channel};
use crate::{
    review::scope,
    authority::{Config, Finding, Outcome, Policy, Scan, layers::Layers},
    facts_types::FileFacts,
    git::{raw::{self, BareCr}, status::is_binary_by},
    law::{self, Judged, approval::of_change, returns, states::Grounds},
    resolvers::{
        self,
        ctx::{Ctx, Listing, Read},
        unity,
    },
    types::FenceResult,
};
use std::{
    borrow::Cow,
    cell::LazyCell,
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

/// The readers keep a Git pack or a folder open and cannot be shared. The lock lends one of them to the threads of a
/// resolver, for a whole list of paths at a time.
pub(super) enum Side<'a> {
    Base(&'a mut (dyn ExtraSource + Send)),
    Candidate(&'a mut (dyn ExtraSource + Send)),
}

impl Read for Mutex<Side<'_>> {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        let side = self.lock().map_err(|_| crate::git::invalid())?;
        let one = |path: &&str| {
            let raw = match &*side {
                Side::Base(source) => source.base(path),
                Side::Candidate(source) => source.cand(path),
            };
            raw.map(|found| found.map(Cow::into_owned))
        };
        paths.iter().map(one).collect()
    }
}

/// The links of a state and all its paths. A plain file with the text of a link leads nobody anywhere, but in the place of
/// a file that goodfence checks it stays a link.
pub(super) fn listing(snapshot: &Snapshot) -> Listing {
    let listing = Listing::new(snapshot.records.iter().map(|(path, &(mode, _))| (path, mode)));
    let leads = |link: &&String| !snapshot.plain_links.contains(*link) || monitored(link);
    let links = snapshot.links.keys().filter(leads).map(|link| (link.clone(), snapshot.links[link].clone())).collect();
    Listing { links, ..listing }
}

pub(super) fn resolve(files: &[FileFacts], s: &Snapshot, cfg: &Config, side: Side<'_>) -> FenceResult<resolvers::Resolution> {
    let includes = |path: &str| cfg.includes(path);
    let ctx = Ctx { files, cfg: cfg.layers(), listing: &listing(s), read: &Mutex::new(side), includes: &includes, unity: None };
    resolvers::in_tree(ctx, &s.data, &s.offsets)
}

/// The target and the change. Each source reads both of them, but only one side at a time.
pub(super) struct Pair<'a, S> {
    pub base: &'a Snapshot,
    pub candidate: &'a Snapshot,
    pub sources: [S; 2],
}

impl<S: ExtraSource + Send> Pair<'_, S> {
    /// Scripts that lose their role by a change of the assemblies, under the settings of the target.
    pub(super) fn transition(
        &mut self,
        target: &Policy,
        commit: &str,
        changed: &BTreeSet<String>,
    ) -> FenceResult<(Vec<Finding>, Vec<String>)> {
        let cfg = target.config.layers();
        if !cfg.csharp.as_ref().is_some_and(|csharp| csharp.unity) {
            return Ok(Default::default());
        }
        let listings = [listing(self.base), listing(self.candidate)];
        let [old, new] = &mut self.sources;
        let (old, new) = (Mutex::new(Side::Base(old)), Mutex::new(Side::Candidate(new)));
        let includes = |path: &str| target.config.includes(path);
        let ctx = |listing, read| Ctx { files: &[], cfg, listing, read, includes: &includes, unity: None };
        let (lost, notices) = unity::check(&ctx(&listings[0], &old), &ctx(&listings[1], &new), commit, changed)?;
        Ok((lost.into_iter().map(Finding::of).collect(), notices))
    }

    /// The verdict of the law. `None` if both sides have a policy with a baseline.
    pub(super) fn judge(
        &mut self,
        asked: Asked<'_>,
        scan: impl Fn(&Ctx<'_>, &Snapshot, &Config) -> FenceResult<Scan>,
    ) -> FenceResult<Option<Outcome>> {
        let (base, candidate) = (self.base, self.candidate);
        let [old, new] = &mut self.sources;
        let sources = [Mutex::new(Side::Base(old)), Mutex::new(Side::Candidate(new))];
        let listings = [listing(base), listing(candidate)];
        let cfg = Layers::default();
        let ctx = |i: usize| Ctx { files: &[], cfg: &cfg, listing: &listings[i], read: &sources[i], includes: &|_| true, unity: None };
        let policy = |s: &'_ Snapshot| s.data.get(crate::authority::FILES[0]).cloned();
        let (raw_b, raw_c) = (policy(base), policy(candidate));
        let added = asked.changed.iter().filter(|path| !base.records.contains_key(*path)).cloned().collect();
        let judged = Judged {
            b: &ctx(0),
            c: &ctx(1),
            channel: asked.channel,
            raw_b: raw_b.as_deref(),
            raw_c: raw_c.as_deref(),
            changed: asked.changed,
            is_step: asked.is_step,
            change: &change([base, candidate], asked.changed),
            day: asked.day,
            is_same: base.records == candidate.records,
            added: &added,
            junit: asked.junit,
            approvals: &asked.grounds.approvals,
            place: asked.grounds.place.as_ref(),
            branch: asked.branch,
            returns: &|| lone_returns([base, candidate], asked.changed, &sources),
        };
        law::judge::judge(&judged, &|side: &Ctx<'_>, cfg: &Config| {
            // A copy of `Ctx` still points to the paths of its side. Without them nobody knows which side it is.
            let place = listings.iter().position(|listing| std::ptr::eq(side.listing, listing));
            let place = place.ok_or_else(|| crate::graph::invalid("the law asked for a state that it was not given"))?;
            let mut found = scan(side, [base, candidate][place], cfg)?;
            if place == 1 {
                let source = sources[1].lock().map_err(|_| crate::git::invalid())?;
                let (Side::Base(source) | Side::Candidate(source)) = &*source;
                (asked.drop_hidden)(&mut found, asked.changed, base, &**source)?;
            }
            Ok(found)
        })
    }
}

/// The change as Git has it, the same wherever it is judged.
fn change(sides: [&Snapshot; 2], changed: &BTreeSet<String>) -> String {
    let paths: BTreeSet<_> = sides.iter().flat_map(|side| side.in_git.keys()).chain(changed).collect();
    of_change(paths.into_iter().map(|path| (path.as_str(), sides.map(|side| side.record_in_git(path)))))
}

/// The changed text files with a carriage return that no line feed follows, and whether the change brought it. A file
/// that only got another name brought nothing, but an old file stands for one new one alone.
fn lone_returns([base, candidate]: [&Snapshot; 2], changed: &BTreeSet<String>, sources: &[Mutex<Side<'_>>; 2]) -> FenceResult<Vec<returns::Return>> {
    let mut found = Vec::new();
    let paths = LazyCell::new(|| {
        let mut out = BTreeMap::<_, [Vec<&str>; 2]>::new();
        for (side, snapshot) in [base, candidate].into_iter().enumerate() {
            snapshot.records.iter().for_each(|(path, (_, digest))| out.entry(*digest).or_default()[side].push(path));
        }
        out
    });
    let mut moved = BTreeMap::new();
    for path in changed {
        let is_link = |snapshot: &Snapshot| snapshot.links.contains_key(path);
        // What the Finder writes is told too, though it blocks nothing. Its first bytes show it, and not the name alone.
        let may_be_finder = scope::named_by_finder(path.as_bytes());
        let is_in_text = |snapshot: &Snapshot, bare: BareCr| bare.is_in_text(is_link(snapshot) || may_be_finder || is_obeyed(path, bare));
        // The recorded answer is also the one for a file that is too large to read.
        let has_none = |snapshot: &Snapshot| {
            snapshot.bare_cr.get(path).is_some_and(|known| *known != BareCr::Unknown && !is_in_text(snapshot, *known))
        };
        if has_none(candidate) {
            continue;
        }
        let read = |snapshot: &Snapshot, source: &Mutex<Side<'_>>| -> FenceResult<Option<Vec<u8>>> {
            let raw = match snapshot.links.get(path) {
                Some(target) => Some(target.clone()),
                None => source.read(&[path])?.pop().flatten(),
            };
            let raw = raw.filter(|raw| is_in_text(snapshot, BareCr::of(raw)) && (is_link(snapshot) || !raw::is_picture(path, raw)));
            Ok(raw.map(|raw| raw::decoded(&raw).into_owned()))
        };
        let Some(new) = read(candidate, &sources[1])? else { continue };
        // A script says in its first bytes that a program obeys it, whatever its name.
        let is_script = new.starts_with(b"#!");
        let bare = BareCr::of(&new);
        let is_finder = scope::by_finder(path.as_bytes(), &new);
        let is_told_anyway = is_link(candidate) || is_script || is_finder || is_obeyed(path, bare);
        if !is_told_anyway && (bare == BareCr::Binary || is_binary_by(&attributes(base, path, &sources[0])?, path)?) {
            continue;
        }
        let is_new = !base.records.contains_key(path);
        let digest = candidate.records[path].1;
        if is_new && !moved.contains_key(&digest) {
            // Under a name that may have any bytes nobody was told about them.
            let is_text = bare.is_in_text(false);
            let told = |side: usize| -> FenceResult<usize> {
                let is_told = |path: &&str| Ok([base, candidate][side].links.contains_key(*path) || is_obeyed(path, bare) || scope::by_finder(path.as_bytes(), &new) || is_text && !raw::is_picture(path, &new) && (is_script || !is_binary_by(&attributes(base, path, &sources[0])?, path)?));
                Ok(paths[&digest][side].iter().map(is_told).collect::<FenceResult<Vec<_>>>()?.into_iter().filter(|told| *told).count())
            };
            moved.insert(digest, told(0)? >= told(1)?);
        }
        let moved = is_new && moved[&digest];
        let old = if moved || has_none(base) { None } else { read(base, &sources[0])? };
        let is_new = !moved && returns::brings(&old.unwrap_or_default(), &new);
        let is_plain = candidate.records.get(path).is_some_and(|record| record.0 == 0o100644);
        found.push(returns::Return { path: path.clone(), is_new, is_finder: is_finder && is_plain });
    }
    Ok(found)
}

/// The Git attributes that the target has for a path. Those of the change could declare its own file binary.
fn attributes(base: &Snapshot, path: &str, source: &Mutex<Side<'_>>) -> FenceResult<BTreeMap<String, Vec<u8>>> {
    let folders = [""].into_iter().chain(path.match_indices('/').map(|(at, _)| &path[..=at]));
    let files: Vec<_> = folders.map(|folder| format!("{folder}.gitattributes")).filter(|file| base.records.contains_key(file)).collect();
    let rows = source.read(&files.iter().map(String::as_str).collect::<Vec<_>>())?;
    Ok(files.into_iter().zip(rows).filter_map(|(file, rows)| Some((file, rows?))).collect())
}

/// What the caller of the law knows and the two states do not show.
pub(super) struct Asked<'a> {
    pub channel: Channel,
    pub changed: &'a BTreeSet<String>,
    pub is_step: bool,
    pub day: &'a str,
    pub junit: Option<(&'a str, &'a [u8])>,
    pub grounds: &'a Grounds,
    /// The branch that a push to another one is meant for, if it is compared with the last commit there.
    pub branch: Option<&'a str>,
    pub drop_hidden: DropHidden,
}

/// Takes the tests out of the change that a condition of the preprocessor hides. The snapshot is that of the target.
pub(super) type DropHidden = fn(&mut Scan, &BTreeSet<String>, &Snapshot, &dyn ExtraSource) -> FenceResult<()>;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        authority::FILES,
        cache::Cache,
        check::{judge_with_base_policy, local::put, objects::{Inputs, both, inputs}, target::tests::Clone, workers},
        git::{admin::Admin, pack::Database, status::tree},
        resolvers::Sources,
    };
    use std::{fs, os::unix::fs::{PermissionsExt, symlink}};

    /// Whoever says yes sees the commit, and later the hook looks at the files on the disk.
    #[test]
    fn a_change_is_the_same_on_the_disk_and_in_its_commit() {
        let clone = Clone::new("change");
        let write = |path: &str, text: &str| fs::write(clone.0.join(path), text).unwrap();
        let commit = || {
            clone.git(&["add", "-A"]);
            clone.git(&["commit", "-q", "-m", "a commit"]);
        };
        let now = |ci: bool| {
            let input = inputs(&clone.0, "main", ci).unwrap();
            change([&input.base, &input.candidate], &input.changed())
        };
        clone.git(&["config", "core.autocrlf", "true"]);
        for path in ["a.py", "README.md", "old.md", "w.sh"] {
            write(path, "x = 1\r\n");
        }
        symlink("a.py", clone.0.join("link")).unwrap();
        commit();
        clone.git(&["switch", "-q", "-c", "work"]);
        let mut seen = vec![now(true)];
        let edits: [(&str, &dyn Fn()); 7] = [
            ("code", &|| write("a.py", "x = 2\r\n")),
            ("docs", &|| write("README.md", "y\r\n")),
            ("a mode", &|| fs::set_permissions(clone.0.join("w.sh"), fs::Permissions::from_mode(0o755)).unwrap()),
            ("a link", &|| fs::remove_file(clone.0.join("link")).and_then(|()| symlink("w.sh", clone.0.join("link"))).unwrap()),
            ("a file with the text of the link", &|| fs::remove_file(clone.0.join("link")).map(|()| write("link", "w.sh")).unwrap()),
            ("an empty file", &|| write("old.md", "")),
            ("no file", &|| fs::remove_file(clone.0.join("old.md")).unwrap()),
        ];
        for (name, edit) in edits {
            edit();
            commit();
            let next = now(true);
            assert!(!seen.contains(&next), "{name}");
            assert_eq!(now(false), next, "{name}");
            seen.push(next);
        }
        // The target moves on, and this branch takes it in.
        clone.git(&["switch", "-q", "main"]);
        write("theirs.md", "x\r\n");
        commit();
        clone.git(&["switch", "-q", "work"]);
        clone.git(&["merge", "-q", "--no-edit", "main"]);
        assert_eq!(Some(&now(true)), seen.last());
        for commit in ["1", "2"].map(|digit| digit.repeat(40)) {
            clone.git(&["update-index", "--add", "--cacheinfo", &format!("160000,{commit},sub")]);
            clone.git(&["commit", "-q", "-m", "a submodule"]);
            assert!(!seen.contains(&now(true)));
            seen.push(now(true));
        }
    }

    /// A target with a policy, and a branch that changes settings. It also has a file whose line ends are older than their rule.
    fn settings_change(name: &str) -> Clone {
        let clone = Clone::new(name);
        clone.git(&["config", "core.autocrlf", "false"]);
        fs::create_dir(clone.0.join(".goodfence")).unwrap();
        for (path, text) in [("doc.md", "a\nb\n"), (FILES[0], "schema = 2\n"), ("ruff.toml", "lint.select = [\"E\", \"F\"]\n")] {
            put_in(&clone, path, text);
        }
        clone.git(&["switch", "-q", "-c", "work"]);
        for (path, text) in [("doc.md", "a\r\nb\r\n"), (".gitattributes", "*.md text\n"), ("ruff.toml", "lint.select = [\"E\"]\n")] {
            put_in(&clone, path, text);
        }
        clone
    }

    fn put_in(clone: &Clone, path: &str, text: &str) {
        fs::write(clone.0.join(path), text).unwrap();
        clone.git(&["add", "--", path]);
        clone.git(&["commit", "-q", "-m", "a commit"]);
    }

    fn read(clone: &Clone, ci: bool) -> Inputs {
        inputs(&clone.0, "main", ci).unwrap()
    }

    fn of(input: &Inputs) -> String {
        change([&input.base, &input.candidate], &input.changed())
    }

    /// By hand and before a push the trees are compared, in CI the merge, and in the hook the files on the disk.
    #[test]
    fn a_change_is_the_same_wherever_it_is_judged() {
        let clone = settings_change("wherever");
        let admin = Admin::objects(&clone.0).unwrap();
        let db = Database::load(&admin.common, admin.cfg.hash).unwrap();
        let [old, new] = ["main", "HEAD"].map(|name| tree(&db, admin.resolve(name).unwrap().oid).unwrap());
        let (base, candidate) = both(&db, (&old, &new), &workers(None).unwrap(), &Cache::default()).unwrap().named_elsewhere();
        let changed = old.keys().chain(new.keys()).filter(|path| old.get(*path) != new.get(*path)).cloned().collect();
        let shown = of(&read(&clone, true));
        assert_eq!(change([&base, &candidate], &changed), shown);
        assert_eq!(of(&read(&clone, false)), shown);
        // With so many files Git's own list answers for what nobody has written since, as it does with the cache.
        fs::create_dir(clone.0.join("many")).unwrap();
        (0..5001).for_each(|i| fs::write(clone.0.join(format!("many/{i}")), "").unwrap());
        clone.git(&["add", "--", "many"]);
        clone.git(&["commit", "-q", "-m", "a commit"]);
        let many = of(&read(&clone, true));
        assert_eq!(of(&read(&clone, false)), many, "by the list of Git");
        // Bytes that somebody writes now do count.
        fs::write(clone.0.join("doc.md"), "a\r\nc\r\n").unwrap();
        assert_ne!(of(&read(&clone, false)), many);
    }

    #[test]
    fn a_change_is_the_same_under_the_policy_of_the_target() {
        let clone = settings_change("base-policy");
        clone.git(&["rm", "-q", FILES[0]]);
        clone.git(&["commit", "-q", "-m", "a commit"]);
        let mut judged = read(&clone, false);
        judge_with_base_policy(&mut judged);
        assert_eq!(of(&judged), of(&read(&clone, true)));
    }

    #[test]
    fn a_change_is_the_same_under_a_policy_of_this_clone() {
        let clone = settings_change("own-policy");
        let mut judged = read(&clone, false);
        for (side, text) in [(&mut judged.base, "schema = 2\n"), (&mut judged.candidate, "schema = 2\nsize.fail_lines = 9\n")] {
            put(side, &Sources::from([(FILES[0].into(), text.into())]));
        }
        assert_eq!(of(&judged), of(&read(&clone, true)));
    }
}
