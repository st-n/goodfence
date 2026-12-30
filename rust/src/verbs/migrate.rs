//! `goodfence migrate`: from the policy with a baseline to the one without. The text of the owner stays, with its
//! comments, and only what version 2 reads in another way is written into it.
use super::accept;
use crate::{
    authority::{FILES, local::Own, syntax},
    git::{self, admin::{Admin, anchor}, index::Index, pack::Database, status::would_store},
    graph::invalid,
    law::{self, policy2::{self, Rules}},
    resolvers::Sources,
    stop::{authority::{NO_FOLDER, discover_git_toplevel, read_commit_policy_tree}, safe_display_text},
    sys,
    types::FenceResult,
    verbs::attach::checkout::clear_leftovers,
};
use gix_hash::ObjectId;
use gix_object::Kind;
use std::{
    fs,
    io::ErrorKind,
    ops::Range,
    path::{Path, PathBuf},
};
use toml::{Spanned, Table, Value, de::{DeTable, DeValue}};

pub(crate) const USAGE: &str = "\
goodfence migrate [--root DIR] [--write]
  Change the policy from version 1 (`schema = 1`, with .goodfence/baseline.toml)
  to version 2, which stores no numbers and no exceptions.
  Without --write it only shows what would change, and what gets weaker.
  A policy that only this clone has goes to version 2 with your yes at a terminal.
  Until then the old one goes on judging.
  Comments stay. Run again, it changes nothing.
  A plain `init` of 0.18 and older wrote no config.toml. Then the defaults of that
  version are written down. A policy that names no branch goes on without one.
  Exit code: 0 done or shown, 2 refused.";

/// The first release that reads a policy of version 2.
const FIRST_READER: &str = "0.19.0";
const LIMIT: u64 = 16 << 20;
/// Where the first builds of this command wrote the new policy.
const ASIDE: &str = ".goodfence/config.toml.new";

pub fn run(args: &[String]) -> i32 {
    match execute(args) {
        Ok(text) => crate::check::render::end("migrate", crate::check::render::print(text.as_bytes()), args.iter().any(|arg| arg == "--write"), 0),
        Err(err) => {
            let shown: Vec<_> = err.message.split('\n').map(safe_display_text).collect();
            eprintln!("goodfence migrate: {}", shown.join("\n"));
            2
        }
    }
}

pub(crate) fn execute(args: &[String]) -> FenceResult<String> {
    let (mut root, mut write) = (PathBuf::from("."), false);
    let mut it = crate::check::split_options(args);
    while let Some(flag) = it.next() {
        match flag {
            "--root" => root = it.next().filter(|dir| !dir.is_empty()).ok_or_else(|| invalid("missing value for --root"))?.into(),
            "--write" => write = true,
            _ => return Err(invalid(format!("unknown option {flag}; see `goodfence migrate --help`"))),
        }
    }
    // A copied command would need the quotes of a shell that nobody knows.
    let again = if root == Path::new(".") { "goodfence migrate --write" } else { "the same command with --write" };
    let absolute = crate::custody::acl::resolve_user_dir(&root)?;
    let root = discover_git_toplevel(&absolute)?.ok_or_else(|| invalid("this folder is not in a Git repository"))?;
    let policy = Found::read(&root)?;
    let text = policy.text()?;
    if law::takes(&policy.files) {
        let now = policy2::read(&policy.files)?.ok_or_else(|| invalid("there is no policy here; `goodfence init` makes one"))?;
        let own = Own::read(&Admin::open(&root)?)?;
        let mut done = policy.finish(&now, write, again)?;
        if let Some(config) = own.as_ref().and_then(|own| own.undecided().ok().flatten()) {
            done += &match Own::changes(own.as_ref(), config) {
                Ok(_) => "Nobody has accepted this text yet, and until then every check is red. The owner runs at a terminal: goodfence accept\n".into(),
                Err(err) => format!("Nobody can accept this text yet: {}\n", err.message),
            };
        }
        return Ok(done);
    }
    let head = policy.committed()?;
    let has_numbers = policy.files.contains_key(FILES[1]) || head.contains_key(FILES[1]);
    is_version_1(text, has_numbers).map_err(|err| with_line(&policy.files, err))?;
    if !policy.files.contains_key(FILES[1]) {
        if head.contains_key(FILES[1]) {
            return Err(invalid(format!("{0} is gone; bring it back first: git checkout HEAD -- {0}", FILES[1])));
        }
        if FILES[2..].iter().any(|path| policy.files.contains_key(*path)) {
            return Err(invalid(format!("{0} is missing while {1} stays; restore {0} first, or remove the remaining version 1 files", FILES[1], policy.old_files().join(", "))));
        }
    }
    // Version 1 does not know this setting, but its owner may have followed the advice below before the first --write.
    let (known, removed) = without_removed(text)?;
    let mut files = policy.files.clone();
    files.insert(FILES[0].into(), known.into_bytes());
    let mut old = policy2::read_compatible(&files).map_err(|err| with_line(&policy.files, err))?.ok_or_else(|| invalid("there is no policy here; `goodfence init` makes one"))?;
    if removed {
        old.block_removed();
    }
    let own = old.config.mode == "local";
    let dropped = policy.dropped(&old, text)?;
    let new = converted(text, &old, &dropped)?;
    if own {
        // What the owner cannot accept is refused before anybody follows the plan.
        Own::changes(None, new.as_bytes())?;
    }
    let lost = policy.old_files();
    if !own {
        policy.refuse_unsaved(&lost)?;
    }
    let mut out = String::from("The policy goes from version 1 to version 2.\n\nIn .goodfence/config.toml:\n");
    out += &difference(if policy.is_plain { "" } else { text }, &new);
    if policy.is_plain {
        out += "There was no such file. These are the defaults that version 1 took then.\n";
    }
    out += &ignored_section(&policy.files);
    out += &dropped;
    if !write {
        out += &format!("\nNothing is written yet. To do it: {again}\n");
        out += if own { "Only a person at a terminal can do that, because it asks for a yes. Until then the old policy goes on judging.\n" } else { "" };
        return Ok(out);
    }
    if own {
        accept::person().map_err(|err| invalid(format!("{}: the policy is for this clone alone, and it asks for a yes. Nothing is written, and the old policy goes on judging", err.message)))?;
        let is_committed = policy.committed()?.keys().any(|path| lost.contains(&path.as_str()));
        // The question comes last on the screen.
        crate::check::render::print(format!("{out}\n").as_bytes())?;
        let admin = Admin::open(&root)?;
        if !accept::confirm(&admin, Own::read(&admin)?.as_ref(), new.as_bytes())? {
            crate::check::render::print(b"Nothing is written. The old policy goes on judging.\n")?;
            return Ok(String::new());
        }
        // The yes is there first: a run that is cut off now leaves the old rules beside the accepted ones, and both judge.
        policy.replace(&new)?;
        return Ok(format!(
            "Done, and accepted. Update goodfence to {FIRST_READER} or later wherever it runs in this clone.\n\
             {} Nothing reads them, and you may delete them: {}\n",
            if is_committed { "The last commit has the old files too, so commit it if you delete them." } else { "No commit has the old files, so they stay." },
            lost.join(", ")
        ));
    }
    policy.replace(&new)?;
    policy.remove(&lost)?;
    out += &format!(
        "\nDone. Now, one after the other:\n  1. Update goodfence to {FIRST_READER} or later wherever it runs, also in the workflow. An older one\n     \
         refuses this policy with exit code 2 and says that it needs an update.\n  2. git add -A .goodfence\n  3. git commit -m \"goodfence: policy of version 2\"\n\
         Merge this without other changes.\n"
    );
    Ok(out)
}

/// Refuses settings that `migrate` cannot turn into a policy, with the way out. Version 1 could do without `schema`, but not
/// without its numbers.
pub(super) fn is_version_1(text: &str, has_numbers: bool) -> FenceResult<()> {
    let settings: Table = toml::from_str(text).map_err(|err| syntax(FILES[0], text, &err))?;
    law::refuse_newer(text.as_bytes())?;
    if settings.contains_key("schema") || has_numbers {
        return law::settings(&Sources::from([(FILES[0].into(), without_removed(text)?.0.into_bytes())])).map(drop);
    }
    Err(invalid(format!(
        "{} exists already, but it does not name its version, so it is no policy. Write `schema = 2` as its first line, or delete the folder .goodfence/ and run `goodfence init`",
        FILES[0]
    )))
}

/// The policy in the work tree.
struct Found {
    root: PathBuf,
    files: Sources,
    /// There is no config.toml, and `files` has the text that says the same.
    is_plain: bool,
}

impl Found {
    fn read(root: &Path) -> FenceResult<Self> {
        let folder = root.join(".goodfence");
        if fs::symlink_metadata(&folder).is_ok_and(|meta| !meta.is_dir()) {
            return Err(invalid(NO_FOLDER));
        }
        let mut files = Sources::new();
        for path in FILES {
            match fs::symlink_metadata(root.join(path)) {
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(failed("read", path, &err)),
                Ok(meta) if !meta.is_file() => return Err(invalid(format!("{path} is a link or no file; put the file itself there"))),
                Ok(_) => files.insert(path.into(), fs::read(root.join(path)).map_err(|err| failed("read", path, &err))?),
            };
        }
        let mut found = Self { root: root.into(), files, is_plain: false };
        if found.files.contains_key(FILES[0]) {
            return Ok(found);
        }
        if found.committed()?.contains_key(FILES[0]) {
            return Err(invalid(format!("{0} is gone; bring it back first: git checkout HEAD -- {0}", FILES[0])));
        }
        if !found.files.contains_key(FILES[1]) {
            return Err(invalid(format!("there is no {}; `goodfence init` makes one", FILES[0])));
        }
        found.files.insert(FILES[0].into(), b"schema = 1\nmode = \"team\"\n".to_vec());
        found.is_plain = true;
        Ok(found)
    }

    fn text(&self) -> FenceResult<&str> {
        // A byte order mark is refused by the reader of the policy, with the reason.
        str::from_utf8(&self.files[FILES[0]]).map_err(|_| invalid(format!("{} is not UTF-8; save it as UTF-8", FILES[0])))
    }

    fn table(&self, path: &str) -> FenceResult<Table> {
        let raw = self.files.get(path).map(|raw| String::from_utf8_lossy(raw)).unwrap_or_default();
        toml::from_str(&raw).map_err(|err| syntax(path, &raw, &err))
    }

    fn old_files(&self) -> Vec<&'static str> {
        FILES[1..].iter().copied().filter(|path| self.files.contains_key(*path)).collect()
    }

    /// A file that is deleted has to be in the last commit, so that nobody loses what stands in it.
    fn refuse_unsaved(&self, paths: &[&str]) -> FenceResult<()> {
        let admin = Admin::open(&self.root)?;
        let db = Database::load(&admin.common, admin.cfg.hash)?;
        let mut batch = db.batch();
        let head = match admin.try_resolve("HEAD")? {
            Some(head) => read_commit_policy_tree(&mut batch, db.peel(head.oid)?)?,
            None => Default::default(),
        };
        // Without the numbers nobody knows whether a limit was tighter than in the settings. Version 2 has none.
        if !law::takes(&self.files) && !self.files.contains_key(FILES[1]) && head.contains_key(FILES[1]) {
            return Err(invalid(format!("{0} is gone; bring it back first: git checkout HEAD -- {0}", FILES[1])));
        }
        let index = git::entry(&admin.git, "index")?.map(|_| Index::load(&admin.git, admin.cfg.hash, true)).transpose()?;
        let mut unsaved = Vec::new();
        for path in paths {
            let same = match (head.get(*path), self.files.get(*path)) {
                (Some(want), Some(live)) => {
                    let stored = ObjectId::from_hex(want.oid.as_bytes()).map_err(|_| git::invalid())?;
                    let raw = gix_object::compute_hash(admin.cfg.hash, Kind::Blob, live).map_err(|_| git::invalid())?;
                    raw == stored || index.as_ref().is_some_and(|index| {
                        would_store(&admin, &mut batch, index, path, live).is_ok_and(|id| id == stored)
                    })
                }
                _ => false,
            };
            if !same {
                unsaved.push(*path);
            }
        }
        if unsaved.is_empty() {
            return Ok(());
        }
        Err(invalid(format!("this would delete {}, which is not committed as it is now; commit it first", unsaved.join(", "))))
    }

    fn committed(&self) -> FenceResult<Sources> {
        let admin = Admin::open(&self.root)?;
        let Some(head) = admin.try_resolve("HEAD")? else { return Ok(Sources::new()) };
        let db = Database::load(&admin.common, admin.cfg.hash)?;
        let mut batch = db.batch();
        let files = read_commit_policy_tree(&mut batch, db.peel(head.oid)?)?;
        files.into_iter().map(|(path, entry)| {
            let id = ObjectId::from_hex(entry.oid.as_bytes()).map_err(|_| crate::git::invalid())?;
            Ok((path, batch.get(id, Kind::Blob)?))
        }).collect()
    }

    /// The policy is of version 2 already. A run that was cut off may have left files behind, and so may somebody who put
    /// the new text there by hand. Nobody has told them yet what gets weaker.
    fn finish(&self, now: &Rules, write: bool, again: &str) -> FenceResult<String> {
        let (left, aside) = (self.old_files(), self.is_leftover(&self.files[FILES[0]]));
        let own = law::settings(&self.files)?.mode == "local";
        let notes = if left.is_empty() { String::new() } else { ignored_section(&self.files) };
        if own && !aside && !left.is_empty() {
            return Ok(format!("The policy is of version 2 already. Nothing reads these files, and you may delete them: {}\n{notes}{}", left.join(", "), self.stays(&self.files[FILES[0]])));
        }
        let left = if own { vec![] } else { left };
        if left.is_empty() && !aside {
            return Ok(format!("The policy is of version 2 already. Nothing to do.\n{}", self.stays(&self.files[FILES[0]])));
        }
        let notes = if left.is_empty() { String::new() } else { notes };
        self.refuse_unsaved(&left)?;
        let before = self.committed()?.remove(FILES[0]).filter(|raw| !law::takes(&Sources::from([(FILES[0].into(), raw.clone())])));
        let before = String::from_utf8_lossy(&before.unwrap_or_default()).into_owned();
        // What nobody reads any more may be broken, and goes all the same.
        let dropped = if left.is_empty() { String::new() } else {
            self.dropped(now, &before).unwrap_or_else(|err| format!("\nNobody can tell what gets weaker: {}\n", err.message))
        };
        let names: Vec<_> = left.iter().copied().chain(aside.then_some(ASIDE)).collect();
        if !write {
            return Ok(format!("The policy is of version 2 already. Nothing reads these files: {}\n{notes}{dropped}\nTo delete them: {again}\n", names.join(", ")));
        }
        self.remove(&names)?;
        let next = if own { "" } else { "Now commit it: git add -A .goodfence\n" };
        Ok(format!("Deleted, because version 2 does not read them: {}\n{notes}{dropped}\n{}{next}", names.join(", "), self.stays(&self.files[FILES[0]])))
    }

    /// One step puts the new text in place, so there is always one whole policy. Nobody else can read it than before.
    fn replace(&self, text: &str) -> FenceResult<()> {
        let write = || -> FenceResult<Vec<String>> {
            let folder = anchor(&self.root)?.open_child_dir(".goodfence")?;
            let check = || {
                if git::optional(&folder, "config.toml", LIMIT)?.as_ref() != self.files.get(FILES[0]).filter(|_| !self.is_plain) {
                    return Err(invalid("somebody changed it in this moment; run the command again"));
                }
                crate::failpoints::hit("migrate_before_rename");
                Ok(())
            };
            // A new file is for the same people as its neighbour.
            if self.is_plain {
                sys::atomic_write_mode(&folder, "config.toml", text.as_bytes(), folder.child_rights("baseline.toml")?, check)?;
            } else {
                sys::atomic_write_like(&folder, "config.toml", text.as_bytes(), folder.child_rights("config.toml")?, check)?;
            }
            let mut lines = clear_leftovers(&folder, Some(text.as_bytes())).unwrap_or_default();
            if self.is_leftover(text.as_bytes()) && fs::remove_file(self.root.join(ASIDE)).is_ok() {
                lines.push(format!("Deleted {ASIDE}: a run that was cut off left it."));
            }
            lines.extend(self.stays(text.as_bytes()).lines().map(str::to_owned));
            Ok(lines)
        };
        let lines = write().map_err(|err| failed("write", FILES[0], &err.message))?;
        lines.iter().for_each(|line| eprintln!("{}", safe_display_text(line)));
        Ok(())
    }

    /// Whether the file beside the policy is a copy of this text. Another one is somebody's own, however short it is.
    fn is_leftover(&self, text: &[u8]) -> bool {
        let path = self.root.join(ASIDE);
        path.symlink_metadata().is_ok_and(|meta| meta.is_file() && meta.len() == text.len() as u64) && fs::read(&path).is_ok_and(|bytes| bytes == text)
    }

    /// The line about a file beside the policy that stays, or nothing.
    fn stays(&self, text: &[u8]) -> String {
        if self.is_leftover(text) || self.root.join(ASIDE).symlink_metadata().is_err() {
            return String::new();
        }
        format!("{ASIDE} stays, because it is not from goodfence. Move it before you commit this folder.\n")
    }

    fn remove(&self, paths: &[&str]) -> FenceResult<()> {
        for path in paths {
            crate::failpoints::hit("migrate_before_delete");
            fs::remove_file(self.root.join(path)).map_err(|err| failed("delete", path, &err))?;
        }
        Ok(())
    }

    /// Everything that the stored files said, and what gets weaker without them.
    fn dropped(&self, rules: &Rules, text: &str) -> FenceResult<String> {
        let config = &rules.config;
        let rows = |table: &Table, key: &str| table.get(key).and_then(Value::as_array).cloned().unwrap_or_default();
        let word = |row: &Value, key: &str| safe_display_text(row.get(key).and_then(Value::as_str).unwrap_or("*"));
        let (baseline, variants, waivers) = (self.table(FILES[1])?, rows(&self.table(FILES[2])?, "variant"), rows(&self.table(FILES[3])?, "waiver"));
        let mut out = String::new();
        if !self.old_files().is_empty() {
            out += if config.mode == "local" {
                "\nNothing reads these files any more, because every change is compared with the target branch itself:\n"
            } else {
                "\nThese files go, because every change is compared with the target branch itself:\n"
            };
            for path in self.old_files() {
                out += &format!("  {path}\n");
            }
            for waiver in &waivers {
                out += &format!("    exception: {} for {}, until {}\n", word(waiver, "rule"), word(waiver, "symbol"), word(waiver, "expires"));
            }
            for variant in &variants {
                let members = variant.get("members").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
                out += &format!("    copy that was allowed: {}\n", members.map(safe_display_text).collect::<Vec<_>>().join(", "));
            }
            out += "  What is on the target may stay. A new exception is an approval of the owner for one change.\n";
        }
        out += "\nWeaker than before:\n";
        let counts_tests = baseline.get("tests").and_then(Value::as_table).is_some_and(|tests| !tests.is_empty());
        // Nobody looks up the numbers of a policy that no commit has, so its owner is told in any case.
        if (counts_tests || config.mode == "local") && !rules.block_removed && floors(text)? {
            out += "  - A removed test is told and does not block. To block it as before: removed = \"block\" under [tests]\n";
        }
        out += &format!(
            "  - Files that are over {} lines already may grow, by less than {} lines together. What another file loses makes no room.\n  \
             - An identical ignored line or copied function elsewhere counts as moved. A repair does not make room for a different\n    \
             ignore, copy or forbidden import elsewhere.\n  \
             - The length of test files, and copies and ignored warnings in them, do not count: an ignore in a test file does not\n    \
             block any more.\n  \
             - New skips and thinner tests in folders that the policy leaves out are not seen.\n",
            config.size_fail_lines(),
            (config.size_fail_lines() / 10).max(1),
        );
        out += "Stricter: a policy that allows more needs an owner's approval in CI, also when it comes alone.\n";
        out += "As before, a new file in an old circle of imports blocks, and a new name for a file there counts as a new file.\n";
        out += if config.mode == "local" {
            "Keep a copy of .goodfence/ first, since no commit has the old files. To go back to version 1, restore that copy; because that loosens the policy, an owner must approve it.\n"
        } else {
            "To go back to version 1, revert the migration commit; because that loosens the policy, an owner must approve it.\n"
        };
        Ok(out)
    }
}

fn failed(what: &str, path: &str, err: &dyn std::fmt::Display) -> crate::types::FenceError {
    invalid(format!("cannot {what} {path}: {err}. What was done until now is a whole policy; run the same command again"))
}

/// Adds the line number when a policy refusal names a file and key without one.
fn with_line(files: &Sources, mut err: crate::types::FenceError) -> crate::types::FenceError {
    let Some((file, rest)) = FILES.into_iter().find_map(|file| Some((file, err.message.strip_prefix(file)?.strip_prefix(": ")?))) else {
        return err;
    };
    if rest.starts_with("line ") {
        return err;
    }
    let Some((key, _)) = rest.strip_prefix('`').and_then(|rest| rest.split_once("`: ")) else { return err };
    let Some(raw) = files.get(file).and_then(|raw| str::from_utf8(raw).ok()) else { return err };
    err.message = format!("{file}: line {}: {rest}", key_line(raw, key));
    err
}

fn line_of(raw: &str, byte: usize) -> usize {
    raw.as_bytes()[..byte.min(raw.len())].iter().filter(|&&b| b == b'\n').count() + 1
}

fn ignored_section(files: &Sources) -> String {
    let notes = unknown_keys(files);
    if notes.is_empty() {
        return String::new();
    }
    let mut out = String::from("\nIgnored in the old files:\n");
    for note in notes {
        out += &format!("  {note}\n");
    }
    out
}

/// Keys (and waiver schema values) that 0.18.0 ignores in version 1 exception files, named with file and line.
fn unknown_keys(files: &Sources) -> Vec<String> {
    let mut found = Vec::new();
    for (file, known, row_key, row_known) in [
        (FILES[2], &["schema", "detector", "variant"][..], "", &[][..]),
        (FILES[3], &["schema", "waiver"][..], "waiver", &["id", "rule", "reason", "expires", "symbol"][..]),
    ] {
        let Some(raw) = files.get(file).and_then(|raw| str::from_utf8(raw).ok()) else { continue };
        let Ok(doc) = DeTable::parse(raw) else { continue };
        for (k, v) in doc.get_ref() {
            let name = k.get_ref().as_ref();
            if !known.contains(&name) || (file == FILES[3] && name == "schema" && v.get_ref().as_integer().is_none_or(|n| n.to_string() != "1")) {
                found.push((file, line_of(raw, k.span().start), safe_display_text(name)));
            } else if name == row_key && let Some(items) = v.get_ref().as_array() {
                for item in items.iter().filter_map(|v| v.get_ref().as_table()) {
                    for (rk, _) in item {
                        let rname = rk.get_ref().as_ref();
                        if !row_known.contains(&rname) {
                            found.push((file, line_of(raw, rk.span().start), safe_display_text(rname)));
                        }
                    }
                }
            }
        }
    }
    found.sort();
    found.into_iter().map(|(file, line, name)| format!("{file}: line {line}: `{name}`")).collect()
}

fn key_line(raw: &str, key: &str) -> usize {
    let Ok(doc) = DeTable::parse(raw) else { return 1 };
    let mut table = doc.get_ref();
    let mut start = 0;
    for part in key.split('.') {
        let (name, idx) = match part.strip_suffix(']').and_then(|s| s.split_once('[')) {
            Some((name, n)) => (name, n.parse::<usize>().ok()),
            None => (part, None),
        };
        let Some((k, v)) = entry(table, name) else { break };
        start = k.start;
        match (idx, v.get_ref()) {
            (Some(i), DeValue::Array(items)) => {
                let Some(item) = items.get(i) else { break };
                start = item.span().start;
                let Some(next) = item.get_ref().as_table() else { break };
                table = next;
            }
            (None, DeValue::Table(next)) => table = next,
            _ => break,
        }
    }
    line_of(raw, start)
}

/// The text without `tests.removed`, and whether it says that a removed test blocks. Another value stays, and is refused.
fn without_removed(text: &str) -> FenceResult<(String, bool)> {
    let doc = DeTable::parse(text).map_err(|err| syntax(FILES[0], text, &err))?;
    let mut edits = Edits { text, list: Vec::new() };
    let found = inner(doc.get_ref(), &["tests"]).and_then(|tests| entry(tests, "removed"));
    let said = found.as_ref().and_then(|(_, value)| value.get_ref().as_str()).filter(|said| ["block", "notice"].contains(said));
    if let (Some((key, value)), Some(_)) = (&found, said) {
        edits.remove(key.start..value.span().end);
    }
    Ok((edits.done(), said == Some("block")))
}

/// Whether the policy of version 1 compares the number of tests.
fn floors(text: &str) -> FenceResult<bool> {
    let doc: Table = toml::from_str(text).map_err(|err| syntax(FILES[0], text, &err))?;
    let tests = doc.get("tests").and_then(|tests| tests.get("integrity")).and_then(|tests| tests.get("per_package_floor"));
    Ok(tests.and_then(Value::as_bool).unwrap_or(true))
}

/// The lines that went and those that came, each one once.
fn difference(old: &str, new: &str) -> String {
    let (old, new): (Vec<_>, Vec<_>) = (old.lines().collect(), new.lines().collect());
    let mut out = String::new();
    for (sign, from, to) in [("-", &old, &new), ("+", &new, &old)] {
        for (i, line) in from.iter().enumerate().filter(|(i, line)| !to.contains(line) && !from[..*i].contains(line)) {
            let times = from[i..].iter().filter(|other| *other == line).count();
            let times = if times > 1 { format!("   ({times} times)") } else { String::new() };
            out += &format!("  {sign} {}{times}\n", safe_display_text(line));
        }
    }
    out
}

type Entry<'a, 'i> = (Range<usize>, &'a Spanned<DeValue<'i>>);

fn entry<'a, 'i>(table: &'a DeTable<'i>, name: &str) -> Option<Entry<'a, 'i>> {
    table.iter().find(|(key, _)| key.get_ref() == name).map(|(key, value)| (key.span(), value))
}

fn inner<'a, 'i>(table: &'a DeTable<'i>, path: &[&str]) -> Option<&'a DeTable<'i>> {
    path.iter().try_fold(table, |table, name| entry(table, name)?.1.get_ref().as_table())
}

/// The owner's text as a policy of version 2, with the same rules as before.
fn converted(text: &str, old: &Rules, dropped: &str) -> FenceResult<String> {
    let doc = DeTable::parse(text).map_err(|err| syntax(FILES[0], text, &err))?;
    let doc = doc.get_ref();
    let mut edits = Edits { text, list: Vec::new() };
    let defaults = policy2::older_defaults();
    let missing = defaults.iter().filter(|(name, _)| entry(doc, name).is_none());
    let more: String = missing.map(|(name, value)| format!("{name} = {value}{}", edits.line_end())).collect();
    match entry(doc, "schema") {
        Some((_, value)) => {
            edits.list.push((value.span(), "2".into()));
            edits.list.push((edits.next_line(value.span().end), more));
        }
        None => edits.list.push((0..0, format!("schema = 2{}{more}", edits.line_end()))),
    }
    if let Some((key, value)) = inner(doc, &["tests", "integrity"]).and_then(|tests| entry(tests, "per_package_floor")) {
        edits.remove(key.start..value.span().end);
    }
    let rules = inner(doc, &["layers"]).and_then(|layers| entry(layers, "forbid")?.1.get_ref().as_array());
    for rule in rules.into_iter().flatten().filter_map(|rule| rule.get_ref().as_table()) {
        if let Some((key, value)) = entry(rule, "waivable") {
            edits.remove(key.start..value.span().end);
        }
    }
    edits.limits(entry(doc, "size").map(|(_, value)| value), [("warn_lines", old.warn_lines()), ("fail_lines", old.config.size_fail_lines())]);
    let new = edits.done();
    // The proof that no rule became another one, whatever the text looked like.
    let same = policy2::read(&Sources::from([(FILES[0].into(), new.clone().into_bytes())])).ok().flatten().is_some_and(|new| {
        new.config == old.config && (new.requires, new.block_removed, &new.owners) == (old.requires, old.block_removed, &old.owners)
    });
    if same {
        return Ok(new);
    }
    Err(invalid(format!("this text cannot be changed line by line. Put this in its place in {} and run the command again:\n{}{dropped}", FILES[0], policy2::render(old)?)))
}

struct Edits<'a> {
    text: &'a str,
    list: Vec<(Range<usize>, String)>,
}

impl Edits<'_> {
    fn line_end(&self) -> &'static str {
        if self.text.contains("\r\n") { "\r\n" } else { "\n" }
    }

    /// Where the line behind `at` begins.
    fn next_line(&self, at: usize) -> Range<usize> {
        let end = self.text[at..].find('\n').map_or(self.text.len(), |n| at + n + 1);
        end..end
    }

    fn line_start(&self, at: usize) -> usize {
        self.text[..at].rfind('\n').map_or(0, |n| n + 1)
    }

    /// Takes out a setting with its line, or with its comma in a table on one line. A comment behind it stays.
    fn remove(&mut self, at: Range<usize>) {
        let (start, end) = (self.line_start(at.start), self.next_line(at.end).start);
        let (before, after) = (&self.text[start..at.start], &self.text[at.end..end]);
        let own_line = !before.contains(['{', ',', '=']) && !after.trim_start().starts_with([',', '}']);
        if own_line {
            let comment = after.trim_start();
            self.list.push((start..end, if comment.starts_with('#') { comment.into() } else { String::new() }));
            return;
        }
        let rest = &self.text[at.end..];
        let space = rest.len() - rest.trim_start().len();
        if rest[space..].starts_with(',') {
            let behind = &rest[space + 1..];
            self.list.push((at.start..at.end + space + 1 + behind.len() - behind.trim_start().len(), String::new()));
        } else {
            let head = self.text[..at.start].trim_end();
            self.list.push((head.strip_suffix(',').map_or(at.start, str::len)..at.end, String::new()));
        }
    }

    /// Writes the limits that held where the text says something else, because the baseline had tighter ones.
    fn limits(&mut self, table: Option<&Spanned<DeValue<'_>>>, limits: [(&str, u32); 2]) {
        let end = self.line_end();
        let size = table.and_then(|table| table.get_ref().as_table());
        let mut missing = Vec::new();
        for ((name, lines), default) in limits.into_iter().zip([1200, 2500]) {
            match size.and_then(|size| entry(size, name)) {
                Some((_, value)) if self.text[value.span()] != lines.to_string() => self.list.push((value.span(), lines.to_string())),
                None if lines != default => missing.push(format!("{name} = {lines}")),
                _ => {}
            }
        }
        if missing.is_empty() {
            return;
        }
        let (Some(size), Some(place)) = (size, table.map(Spanned::span)) else {
            let at = self.text.len();
            self.list.push((at..at, format!("{end}[size]{end}{}{end}", missing.join(end))));
            return;
        };
        // Beside a setting that is there already, in the way in which that one is written.
        let Some(at) = size.keys().map(|key| key.span().start).min() else {
            self.list.push(if self.text[place.clone()].starts_with('{') {
                (place, format!("{{ {} }}", missing.join(", ")))
            } else {
                (self.next_line(place.end), missing.iter().map(|setting| format!("{setting}{end}")).collect())
            });
            return;
        };
        let before = &self.text[self.line_start(at)..at];
        self.list.push(if before.contains('{') {
            (at..at, format!("{}, ", missing.join(", ")))
        } else {
            let start = self.line_start(at);
            (start..start, missing.iter().map(|setting| format!("{before}{setting}{end}")).collect())
        });
    }

    fn done(mut self) -> String {
        self.list.sort_by_key(|(at, _)| (at.start, at.end));
        let (mut out, line_end) = (self.text.to_owned(), self.line_end());
        for (at, new) in self.list.into_iter().rev() {
            // The last line may lack its end.
            let gap = if at.start == self.text.len() && !new.is_empty() && !out[..at.start].ends_with('\n') { line_end } else { "" };
            out.replace_range(at, &format!("{gap}{new}"));
        }
        out
    }
}
