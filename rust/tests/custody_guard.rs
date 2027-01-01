//! Every new read of authority belongs at the boundary that checks the opened handle.
use std::{collections::BTreeMap, fs, path::Path};

const TOKENS: &[&str] = &[
    "fs::read", "File::open", "OpenOptions", "lstat_posix", "MetadataExt", "st_uid",
    "0o002", "0o020", "0o022", "open_child_file(",
    "open_checked(", "open_anyones(", "open_raw_dir(", "readlink_child(",
];

// Existing readers outside repository custody, by file and operation. Delete entries as readers migrate.
const EXISTING: &[(&str, &str, usize)] = &[
    ("check/mod.rs", "fs::read", 1),
    ("check/publish.rs", "fs::read", 9),
    ("check/publish.rs", "lstat_posix", 5),
    ("check/publish.rs", "0o022", 1),
    ("check/render/rules.rs", "fs::read", 4),
    ("custody/acl.rs", "lstat_posix", 3),
    ("custody/acl.rs", "0o020", 1),
    ("custody/acl.rs", "0o022", 1),
    ("custody/acl.rs", "open_child_file(", 2),
    ("custody/home.rs", "lstat_posix", 2),
    ("custody/state.rs", "lstat_posix", 1),
    ("custody/state.rs", "MetadataExt", 1),
    ("custody/walk.rs", "open_child_file(", 1),
    ("git/admin.rs", "fs::read", 1),
    ("git/admin.rs", "lstat_posix", 1),
    ("git/against_git.rs", "fs::read", 6),
    ("git/belonging.rs", "fs::read", 2),
    ("git/belonging.rs", "lstat_posix", 1),
    ("git/status.rs", "fs::read", 1),
    ("git/status.rs", "File::open", 1),
    ("git/user.rs", "fs::read", 1),
    ("git/user.rs", "File::open", 1),
    ("hostcfg.rs", "lstat_posix", 1),
    ("hostcfg.rs", "0o002", 1),
    ("hostcfg.rs", "0o020", 1),
    ("hostcfg.rs", "0o022", 1),
    ("hostcfg.rs", "open_child_file(", 2),
    ("impact/cli.rs", "open_child_file(", 1),
    ("impact/state.rs", "lstat_posix", 1),
    ("impact/state.rs", "open_child_file(", 1),
    ("law/approval.rs", "fs::read", 2),
    ("law/policy2.rs", "fs::read", 1),
    ("law/request.rs", "File::open", 1),
    ("lease/engine.rs", "open_child_file(", 3),
    ("lease/mod.rs", "fs::read", 1),
    ("lease/mod.rs", "File::open", 1),
    ("lease/mod.rs", "MetadataExt", 1),
    ("prepush/remote.rs", "fs::read", 3),
    ("prepush/remote.rs", "MetadataExt", 1),
    ("review/folder.rs", "fs::read", 2),
    ("review/folder.rs", "File::open", 1),
    ("review/folder.rs", "OpenOptions", 3),
    ("review/folder.rs", "MetadataExt", 1),
    ("review/folder.rs", "0o002", 1),
    ("review/secrets.rs", "open_child_file(", 1),
    ("skills/files.rs", "open_child_file(", 1),
    ("skills/links.rs", "fs::read", 2),
    ("skills.rs", "fs::read", 1),
    ("stop/adapter.rs", "MetadataExt", 1),
    ("stop/authority.rs", "fs::read", 1),
    ("stop/authority.rs", "lstat_posix", 1),
    ("stop/authority.rs", "MetadataExt", 1),
    ("stop/conversation.rs", "fs::read", 4),
    ("stop/conversation.rs", "OpenOptions", 3),
    ("stop/conversation.rs", "0o022", 1),
    ("stop/entries.rs", "MetadataExt", 1),
    ("stop/folders.rs", "fs::read", 4),
    ("stop/folders.rs", "MetadataExt", 2),
    ("stop/gate.rs", "fs::read", 1),
    ("stop/record.rs", "MetadataExt", 1),
    ("stop/state.rs", "OpenOptions", 3),
    ("stop/state.rs", "MetadataExt", 1),
    ("supervisor/foreign.rs", "MetadataExt", 1),
    ("supervisor/foreign.rs", "0o022", 1),
    ("supervisor/runtime.rs", "lstat_posix", 7),
    ("supervisor/runtime.rs", "0o002", 2),
    ("supervisor/runtime.rs", "0o020", 2),
    ("supervisor/runtime.rs", "0o022", 2),
    ("upgrade.rs", "fs::read", 2),
    ("verbs/attach/hook.rs", "fs::read", 1),
    ("verbs/attach/hook.rs", "File::open", 1),
    ("verbs/bug_report/bundle.rs", "fs::read", 2),
    ("verbs/bug_report/crash.rs", "open_child_file(", 1),
    ("verbs/cpp_import/compdb/pins.rs", "lstat_posix", 1),
    ("verbs/cpp_import/compdb/pins.rs", "0o002", 1),
    ("verbs/cpp_import/compdb/pins.rs", "open_child_file(", 1),
    ("verbs/facts.rs", "fs::read", 1),
    ("verbs/init/publish.rs", "fs::read", 2),
    ("verbs/init/publish.rs", "File::open", 1),
    ("verbs/init/repo.rs", "fs::read", 1),
    ("verbs/migrate.rs", "fs::read", 2),
];

type Counts = BTreeMap<(String, String), usize>;

fn count(found: &mut Counts, file: &str, source: &str) {
    let compact: String = source.split_whitespace().collect();
    // A grouped import lets a call use just `read`, possibly under a local alias.
    let imported = compact.split("fs::{").skip(1)
        .filter_map(|group| group.split_once('}'))
        .flat_map(|(names, _)| names.split(','))
        .filter(|name| *name == "read" || name.starts_with("readas") || name.starts_with("read_to_"))
        .count();
    if imported > 0 {
        found.insert((file.into(), "grouped fs::read".into()), imported);
    }
    for &token in TOKENS {
        let n = compact.matches(token).count();
        if n > 0 { found.insert((file.into(), token.into()), n); }
    }
}

fn inspect(root: &Path, dir: &Path, found: &mut Counts) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.strip_prefix(root).unwrap().to_str().unwrap().replace('\\', "/");
        if matches!(name.as_str(), "sys" | "custody/open.rs") || name.ends_with("tests.rs") { continue; }
        if path.is_dir() {
            inspect(root, &path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            count(found, &name, &fs::read_to_string(path).unwrap());
        }
    }
}

#[test]
fn raw_reads_and_permission_tests_stay_at_the_boundary() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Counts::new();
    inspect(&src, &src, &mut found);
    for &(file, token, n) in EXISTING {
        assert_eq!(found.remove(&(file.into(), token.into())), Some(n), "{file} {token}: remove retired exceptions");
    }
    assert!(found.is_empty(), "new custody exceptions: {found:#?}");
}

#[test]
fn whitespace_does_not_hide_a_second_call_in_an_existing_file() {
    let mut found = Counts::new();
    count(&mut found, "sample.rs", "use std::fs;");
    assert!(found.is_empty());
    count(&mut found, "sample.rs", "fs::read(a)?; fs :: read (b)?;");
    assert_eq!(found.get(&("sample.rs".into(), "fs::read".into())), Some(&2));
}

#[test]
fn grouped_imports_cannot_hide_a_file_read() {
    let mut found = Counts::new();
    count(&mut found, "sample.rs", "use std::fs::{DirEntry, FileType, read_dir};");
    assert!(found.is_empty());
    count(&mut found, "sample.rs", "use std::fs :: {DirEntry, read, read_to_string as text};");
    assert_eq!(found.get(&("sample.rs".into(), "grouped fs::read".into())), Some(&2));
}
