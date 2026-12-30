use super::*;
use crate::{
    authority::{Config, FILES},
    verbs::import_session::tests::{Project, write},
};
use serde_json::json;
use std::fs;

const POLICY: &str = r#"# keep this comment
languages = ["cpp"]
[layers.cpp]
include_roots = []
[[layers.forbid]]
id = "private"
langs = ["cpp"]
from = ["src/**"]
to = ["inc/**"]
reason = "Private implementation"
"#;
const SECRET: &str = "DO_NOT_PRINT";

impl Project {
    fn without_git() -> Self {
        let project = Self::with(&[(FILES[0], POLICY), ("src/a.cpp", ""), ("inc/secret.h", ""), ("other/a.h", "")]);
        project.build(&["-Iinc"]);
        project
    }

    fn new() -> Self {
        let project = Self::without_git();
        project.init();
        project
    }

    fn database(&self, place: &str, options: &[&str]) -> PathBuf {
        let words = [&["clang++"], options, &["src/a.cpp"]].concat();
        let path = self.dir.join(place).join("compile_commands.json");
        write(&path, json!([{"file": "src/a.cpp", "directory": "/builder/tree", "arguments": words}]).to_string());
        path
    }

    /// The database that every run reads.
    fn build(&self, options: &[&str]) {
        self.database("pkg", options);
    }

    fn run_with(&self, words: &[&str], last: impl FnOnce()) -> FenceResult<Answer> {
        let mut args = vec!["--map-prefix".to_owned(), "/builder/tree=.".into()];
        if !words.iter().any(|w| *w == "--root" || w.starts_with("--root=")) {
            args.extend(["--root".to_owned(), self.root.to_str().unwrap().into()]);
        }
        if !words.contains(&"--colcon") {
            args.extend(["--db".to_owned(), self.dir.join("pkg/compile_commands.json").to_str().unwrap().into()]);
        }
        args.extend(words.iter().map(|&word| word.to_owned()));
        let options = parse(&args)?;
        check(&options)?;
        execute(&options, last)
    }

    fn run(&self, words: &[&str], code: i32) -> Answer {
        let answer = self.run_with(words, || ()).unwrap();
        assert_eq!(answer.code, code, "{answer:?}");
        answer
    }

    fn refusal(&self, words: &[&str]) -> String {
        self.run_with(words, || ()).unwrap_err().message
    }

    fn make_local(&self) -> String {
        self.put(FILES[0], format!("mode = \"local\"\ntarget = \"main\"\n{POLICY}"));
        self.put(FILES[1], "schema = 1\ndetector = \"goodfence/2\"\n");
        self.accept();
        self.policy()
    }
}

fn says(answer: &Answer, part: &str) -> bool {
    answer.lines.iter().any(|line| line.contains(part))
}

#[test]
fn a_proposal_is_verified_only_from_a_commit() {
    let project = Project::new();
    project.build(&["-Iinc", "-DKEY=DO_NOT_PRINT", "-isystem/opt/DO_NOT_PRINT"]);
    let proposal = project.run(&[], 0);
    assert!(says(&proposal, "host-system sha256=") && !format!("{proposal:?}").contains(SECRET));
    project.run(&["--verify"], 1);

    let policy = POLICY.to_owned() + &proposal.tables;
    project.put(FILES[0], &policy);
    let early = project.run(&["--verify"], 1);
    // The policy of the commit is the one that is compared, and it has no tables yet.
    assert!(says(&early, "review worktree-policy") && says(&early, "review profiles"));
    project.commit();
    let verified = project.run(&["--verify"], 0);
    assert!(verified.tables.is_empty() && says(&verified, "verified"));

    // Files that no commit has do not count.
    project.put("src/b.cpp", "");
    project.run(&["--verify"], 0);
    assert!(says(&project.run(&[], 1), "uncovered src/b.cpp"));
    project.commit();
    project.run(&["--verify"], 1);
}

#[test]
fn each_policy_file_has_to_be_the_one_of_the_commit() {
    let project = Project::new();
    project.put(FILES[0], POLICY.to_owned() + &project.run(&[], 0).tables);
    for (path, text) in [(FILES[1], "schema = 1\ndetector = \"goodfence/2\"\n"), (FILES[2], "schema = 1\n"), (FILES[3], "schema = 1\n")] {
        project.put(path, text);
    }
    project.commit();
    project.run(&["--verify"], 0);
    for path in FILES {
        let old = fs::read(project.root.join(path)).unwrap();
        project.put(path, [&old[..], b"\n"].concat());
        assert!(says(&project.run(&["--verify"], 1), "review worktree-policy"), "{path}");
        project.put(path, old);
    }
    project.run(&["--verify"], 0);
}

#[test]
fn line_ends_that_git_changes_are_no_difference() {
    let project = Project::new();
    project.put(".gitattributes", "*.toml text\n");
    let policy = POLICY.to_owned() + &project.run(&[], 0).tables;
    project.put(FILES[0], &policy);
    project.commit();
    project.put(FILES[0], policy.replace('\n', "\r\n"));
    project.run(&["--verify"], 0);
}

#[test]
fn a_policy_that_git_ignores_is_not_the_one_of_the_commit() {
    let project = Project::new();
    project.git(&["rm", "-q", "--cached", FILES[0]]);
    project.put(".gitignore", ".goodfence/\n");
    project.commit();
    assert!(says(&project.run(&["--verify"], 1), "review worktree-policy"));
}

#[test]
fn a_part_of_the_build_is_a_partial_proposal() {
    let project = Project::new();
    project.put("src/b.C", "");
    project.database("build/one", &["-Iinc"]);
    project.database("build/two", &["-Iother"]);
    let folder = project.dir.join("build");
    let folder = folder.to_str().unwrap();
    let all = project.run(&["--colcon", folder], 1);
    assert!(all.tables.starts_with("# Partial proposal - review required\n[[") && says(&all, "uncovered=1"));
    let database = project.dir.join("pkg/compile_commands.json");
    let part = project.run(&["--colcon", folder, "--scope", "src/*.cpp", "--db", database.to_str().unwrap()], 0);
    assert_eq!(part.tables.matches("from = [\"src/a.cpp\"]").count(), 2, "{}", part.tables);
    assert!(["databases=3", "duplicates=1", "variants=2"].iter().all(|count| says(&part, count)));
}

#[test]
fn writing_appends_and_changes_nothing_else() {
    for (policy, end) in [(POLICY.to_owned(), "\n"), (POLICY.replace('\n', "\r\n"), "\r\n"), (POLICY.trim_end().to_owned(), "\n")] {
        let project = Project::new();
        project.put(FILES[0], &policy);
        assert!(says(&project.run(&["--write"], 0), "Config updated."));
        let written = project.policy();
        assert!(written.starts_with(&policy) && written.ends_with(&format!("include_roots = [\"inc\"]{end}")));
        assert_eq!(written.matches('\n').count(), written.matches(end).count());
        let time = |project: &Project| fs::metadata(project.root.join(FILES[0])).unwrap().modified().unwrap();
        let before = time(&project);
        assert!(says(&project.run(&["--write"], 0), "Config already matches."));
        assert_eq!((project.policy(), time(&project)), (written, before));
        project.commit();
        project.run(&["--verify"], 0);
    }
}

#[test]
fn what_changes_before_the_end_refuses_the_run() {
    type Change = fn(&Project);
    let changes: [(&str, Change); 8] = [
        ("database", |p| p.build(&["-Iinc", "-Iother"])),
        ("config", |p| p.put(FILES[0], p.policy() + "# somebody else\n")),
        ("waivers", |p| p.put(FILES[3], "# somebody else\n")),
        ("source", |p| p.put("src/a.cpp", "int a;\n")),
        ("new file", |p| p.put("src/b.cpp", "")),
        ("no file", |p| fs::remove_file(p.root.join("other/a.h")).unwrap()),
        ("commit", |p| p.git(&["commit", "-q", "--allow-empty", "-m", "y"])),
        ("record of the owner", |p| fs::remove_file(p.root.join(".git").join(crate::authority::local::PIN_FILE)).unwrap()),
    ];
    for (what, change) in changes {
        for flag in ["--write", "--root"] {
            let project = Project::new();
            project.make_local();
            let words = if flag == "--write" { vec![flag] } else { vec![] };
            if words.is_empty() && what == "record of the owner" {
                continue; // Only writing asks for it.
            }
            let mut after = String::new();
            let error = project.run_with(&words, || {
                change(&project);
                after = project.policy();
            });
            assert!(error.is_err(), "{what} {words:?}");
            assert_eq!(project.policy(), after, "{what} {words:?}");
        }
    }
}

#[cfg(feature = "failpoints")]
#[test]
fn what_changes_in_the_last_moment_stops_the_write() {
    let _serial = crate::failpoints::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let release = json!([{"file": "src/a.cpp", "directory": "/builder/tree", "arguments": ["clang++", "-Iother", "src/a.cpp"]}]).to_string();
    let changes = [
        ("waivers", FILES[3], "# somebody else\n".to_owned(), "changed meanwhile"),
        ("source", "src/a.cpp", "int a;\n".into(), "changed meanwhile"),
        ("new file", "src/b.cpp", String::new(), "changed meanwhile"),
        ("database", "../pkg/compile_commands.json", release, "inputs changed"),
    ];
    for in_git in [true, false] {
        for (what, path, text, reason) in &changes {
            let project = if in_git { Project::new() } else { Project::without_git() };
            let (place, text) = (project.root.join(path), text.clone());
            // The hook is there for the whole process, and other tests write files too.
            let here = std::thread::current().id();
            let hook = move |_: &str| if std::thread::current().id() == here { write(&place, &text) };
            crate::failpoints::install("atomic_write_before_rename", Box::new(hook));
            let result = project.run_with(&["--write"], || ());
            crate::failpoints::clear("atomic_write_before_rename");
            assert!(result.unwrap_err().message.contains(reason), "{what}");
            assert_eq!(project.policy(), POLICY, "{what}");
            // Nothing is left of the new policy.
            let left = fs::read_dir(project.root.join(".goodfence")).unwrap().count();
            assert_eq!(left, 1 + usize::from(*what == "waivers"), "{what}");
        }
    }
}

#[test]
fn a_policy_of_this_clone_has_to_be_accepted_first() {
    let project = Project::new();
    let policy = project.make_local();
    project.put(FILES[3], "# not accepted\n");
    assert!(project.refusal(&["--write"]).contains("accepted"));
    project.accept();
    assert!(says(&project.run(&["--write"], 0), "Only this clone has the policy"));
    assert!(project.policy().len() > policy.len());
    // The import changed it, and that is for the owner to accept too.
    assert!(project.refusal(&["--write"]).contains("accepted"));
}

#[test]
fn managed_tables_that_do_not_fit_are_never_written_over() {
    let project = Project::new();
    project.build(&["-Iinc", "-Iother"]);
    let good = project.run(&[], 0).tables;
    let rule = POLICY[POLICY.find("[[layers.forbid]]").unwrap()..].replace("private", "ue-incorrect");
    for (what, tables) in [
        ("stale", good.replace("db-", "db-x")),
        ("order", good.replace("\"inc\", \"other\"", "\"other\", \"inc\"")),
        ("overlap", good.clone() + &good.replace("db-", "manual-")),
        ("rule", good.clone() + &rule),
    ] {
        let policy = POLICY.to_owned() + &tables;
        project.put(FILES[0], &policy);
        project.commit();
        project.run(&["--verify"], 1);
        let reason = if matches!(what, "stale" | "order") { "stale managed tables" } else { "incompatible managed policy" };
        assert!(project.refusal(&["--write"]).contains(reason), "{what}");
        assert_eq!(project.policy(), policy, "{what}");
    }
    project.put(FILES[0], POLICY.to_owned() + &good);
    project.commit();
    project.run(&["--verify"], 0);
}

#[test]
fn an_incomplete_proposal_is_never_written() {
    let project = Project::new();
    let other = |i| format!("[[layers.cpp.search]]\nid = \"other-{i}\"\nfrom = [\"other/**\"]\ninclude_roots = []\n");
    let full = POLICY.to_owned() + &(0..256).map(other).collect::<String>();
    project.put(FILES[0], &full);
    let proposal = project.run(&[], 1);
    assert!(proposal.tables.starts_with("# Partial") && says(&proposal, "profiles=257") && says(&proposal, "review policy-limit"));
    project.run(&["--write"], 1);
    assert_eq!(project.policy(), full);

    project.put(FILES[0], POLICY);
    project.put("src/uncovered.c", "");
    project.run(&["--write"], 1);
    assert_eq!(project.policy(), POLICY);
}

#[test]
fn a_config_that_takes_no_more_tables_stays_as_it_is() {
    let project = Project::new();
    let inline = POLICY.replace("include_roots = []", "include_roots = []\nsearch = []");
    let no_root = POLICY.replace("include_roots = []", "include_roots = [\"gone\"]");
    let by_hand = POLICY.to_owned() + "[[layers.cpp.search]]\nid = \"mine\"\nfrom = [\"other/**\"]\ninclude_roots = [\"gone\"]\n";
    let no_language = POLICY.replace("[\"cpp\"]\n[layers.cpp]", "[\"rust\"]\n[layers.cpp]");
    let no_table = "languages = [\"cpp\"]\n".to_owned();
    for (policy, reason) in [(inline, "cannot append"), (no_root, "gone"), (by_hand, "missing C++ root"), (no_language, "`languages`"), (no_table, "existing C++ policy")] {
        project.put(FILES[0], &policy);
        assert!(project.refusal(&["--write"]).contains(reason), "{reason}");
        assert_eq!(project.policy(), policy);
    }
    fs::remove_file(project.root.join(FILES[0])).unwrap();
    assert!(project.refusal(&["--write"]).contains("existing config"));
    assert!(says(&project.run(&[], 0), "Add [layers.cpp]"));
}

#[test]
fn a_header_that_the_build_writes_is_named_for_a_person() {
    let project = Project::new();
    project.put("src/a.cpp", "#include \"build/missing.h\"\n#include \"generated/present.h\"\n#include \"ordinary.h\"\n");
    project.put("inc/generated/present.h", "");
    // Nothing is built from it.
    project.put("src/alone.h", "#include \"build/other.h\"\n");
    let proposal = project.run(&[], 0);
    let named: Vec<_> = proposal.lines.iter().filter(|line| line.starts_with("generated-candidate")).collect();
    assert_eq!(named, [r#"generated-candidate ["src/a.cpp",1,"build/missing.h"]"#]);
    project.commit();
    fs::remove_file(project.root.join("inc/generated/present.h")).unwrap();
    assert!(says(&project.run(&[], 0), "generated/present.h"));
    // A comparison reads the commit, whatever lies on the disk.
    project.put("src/a.cpp", "#include \"build/new.h\"\n");
    let verified = project.run(&["--verify"], 1);
    assert!(says(&verified, "build/missing.h") && !says(&verified, "build/new.h") && !says(&verified, "present.h"));
}

#[test]
fn a_header_that_nobody_can_read_leaves_the_proposal_open() {
    let project = Project::new();
    let no_rules = "languages = [\"cpp\"]\n";
    project.put("src/a.cpp", "#include \"secret.h\"\n");
    // Nothing is built from it.
    project.put("inc/alone.h", b"\xff");
    for (header, named) in [(&b"\n/* no end"[..], "unreadable inc/secret.h:2: cpp-unterminated-comment"), (b"// \xe9\n/* no end", "unreadable inc/secret.h:2: cpp-unterminated-comment")] {
        for policy in [POLICY, no_rules] {
            project.put("inc/secret.h", header);
            project.put(FILES[0], policy);
            let proposal = project.run(&[], 1);
            assert!(says(&proposal, named) && says(&proposal, "unreadable=1") && says(&proposal, "review unreadable"), "{proposal:?}");
            assert!(proposal.tables.starts_with("# Partial proposal") && !says(&proposal, "alone.h"), "{proposal:?}");
            if policy == no_rules {
                continue;
            }
            assert!(says(&project.run(&["--write"], 1), named));
            assert_eq!(project.policy(), policy);
            project.put(FILES[0], policy.to_owned() + &proposal.tables);
            project.commit();
            assert!(says(&project.run(&["--verify"], 1), named));
            project.put("inc/secret.h", "");
            project.commit();
            project.run(&["--verify"], 0);
        }
    }
}

#[test]
fn what_hides_nothing_of_the_project_does_not_stop_the_import() {
    let project = Project::new();
    let policy = format!("exclude_dirs = [\"left\"]\n{POLICY}");
    project.put("src/a.cpp", "#include \"secret.h\"\n#include \"left/out.h\"\n");
    project.put("inc/secret.h", b"// \xe9\n#include \"next.h\"\n");
    project.put("inc/left/out.h", b"\xe9 /* no end");
    project.put(FILES[0], &policy);
    let proposal = project.run(&[], 0);
    for named in ["harmless inc/secret.h: invalid-utf8", "harmless inc/left/out.h:1: cpp-unterminated-comment", "harmless=3"] {
        assert!(says(&proposal, named), "{proposal:?}");
    }
    // The include behind the letter counts.
    project.put("inc/next.h", "/* no end");
    assert!(says(&project.run(&[], 1), "unreadable inc/next.h:1: cpp-unterminated-comment"));
    project.put("inc/next.h", "");
    project.run(&["--write"], 0);
    project.commit();
    project.run(&["--verify"], 0);
}

#[cfg(unix)]
#[test]
fn a_source_that_nobody_can_open_is_uncovered() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let project = Project::new();
    project.run(&[], 0);
    symlink("a.cpp", project.root.join("src/b.cpp")).unwrap();
    project.commit();
    let policy = project.policy();
    for words in [&[][..], &["--write"], &["--verify"]] {
        assert!(says(&project.run(words, 1), "uncovered src/b.cpp: symlink"));
    }
    assert_eq!(project.policy(), policy);
    // What the policy leaves out, or the run is not about, stops nothing.
    project.run(&["--scope", "src/a.cpp"], 0);
    project.put(FILES[0], policy.replacen("languages", "generated_globs = [\"src/b.cpp\"]\nlanguages", 1));
    project.run(&[], 0);
    project.put(FILES[0], policy);

    fs::remove_file(project.root.join("src/b.cpp")).unwrap();
    project.put("src/b.cpp", "");
    project.commit();
    fs::set_permissions(project.root.join("src/b.cpp"), fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(project.root.join("src/b.cpp")).is_err() {
        assert!(says(&project.run(&[], 1), "uncovered src/b.cpp: unreadable"));
    }
}

#[test]
fn a_database_from_windows_is_named_where_nobody_can_read_it() {
    let project = Project::new();
    let row = json!([{"file": "a.cpp", "directory": r"C:\DO_NOT_PRINT", "arguments": ["cl", "a.cpp"]}]);
    write(&project.dir.join("pkg/compile_commands.json"), row.to_string());
    let proposal = project.run(&[], 1);
    assert_eq!(says(&proposal, "The database has paths of Windows. Run the import there"), !cfg!(windows), "{proposal:?}");
    assert!(!format!("{proposal:?}").contains(SECRET));
}

#[test]
fn many_unreadable_headers_are_counted_and_a_few_are_named() {
    let project = Project::new();
    let names: Vec<_> = (0..20).map(|i| format!("inc/h{i:02}.h")).collect();
    names.iter().for_each(|name| project.put(name, "/* no end"));
    project.put("src/a.cpp", names.iter().map(|name| format!("#include \"{}\"\n", &name[4..])).collect::<String>());
    let proposal = project.run(&[], 1);
    assert_eq!(proposal.lines.iter().filter(|line| line.starts_with("unreadable inc/")).count(), 16);
    assert!(says(&proposal, "unreadable=20"), "{proposal:?}");
}

#[test]
fn a_place_without_a_sound_policy_is_refused() {
    let project = Project::new();
    project.put(FILES[0], format!("unknown = \"{SECRET}\""));
    for words in [&[][..], &["--write"], &["--verify"]] {
        let refusal = project.refusal(words);
        assert!(refusal.starts_with("invalid policy") && !refusal.contains(SECRET), "{refusal}");
    }
    project.put(FILES[0], POLICY);
    let below = project.root.join("src");
    assert_eq!(project.refusal(&["--root", below.to_str().unwrap()]), "expected repository root");
    fs::rename(project.root.join(".goodfence"), project.root.join(".Goodfence")).unwrap();
    assert!(project.refusal(&[]).contains("unsafe policy path"));
}

#[cfg(unix)]
#[test]
fn a_policy_behind_a_link_is_refused() {
    let project = Project::new();
    let path = project.root.join(FILES[0]);
    let elsewhere = project.dir.join("config.toml");
    fs::rename(&path, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    assert!(project.refusal(&[]).contains("unsafe policy path"));
    project.commit();
    fs::remove_file(&path).unwrap();
    fs::copy(&elsewhere, &path).unwrap();
    assert!(project.refusal(&["--verify"]).contains("unsafe policy path"));
    fs::remove_file(&path).unwrap();
    fs::hard_link(&elsewhere, &path).unwrap();
    assert!(project.refusal(&[]).contains("unsafe policy path"));
}

#[test]
fn outside_of_git_a_proposal_is_possible_and_a_comparison_is_not() {
    let project = Project::without_git();
    assert!(project.run(&[], 0).tables.starts_with("[["));
    assert_eq!(project.refusal(&["--verify"]), "expected repository root");
    assert!(project.run_with(&[], || project.put("src/b.cpp", "")).is_err());
    project.git(&["init", "-q"]);
    assert!(project.refusal(&[]).contains("no commit yet"));
}

#[test]
fn odd_names_come_back_from_the_tables() {
    let odd = |text: &str| vec![text.to_owned()];
    let mut profiles: Vec<_> = ["a \"quoted\" name", "back'tick", "\u{e4}/\u{1f980}", "x\u{7f}y"].iter().enumerate().map(|(i, name)| CppSearch {
        id: format!("db-{i}"),
        from: odd(name),
        include_roots: odd(name),
        quote_roots: vec![],
        system_roots: vec![],
        entry_root: None,
    }).collect();
    profiles[1].quote_roots = odd("q");
    profiles[1].system_roots = odd("s");
    profiles[2].entry_root = Some("\u{e4}/\u{1f980}".into());
    profiles[2].include_roots.insert(0, "z".into());
    let text = tables::search(&profiles);
    assert!(text.is_ascii());
    #[derive(serde::Deserialize)]
    struct Search {
        search: Vec<CppSearch>,
    }
    let read: Search = toml::from_str(&text.replace("[[layers.cpp.search]]", "[[search]]")).unwrap();
    assert_eq!(read.search, profiles);
}

#[test]
fn options_without_a_meaning_are_refused() {
    let words = |line: &str| line.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    let answer = |line: &str| parse(&words(line)).and_then(|options| check(&options).map(|()| options)).map_err(|e| e.message);
    for (line, reason) in [
        ("", "supply --db"),
        ("--unreal --map-prefix /foo=.", "require a database"),
        ("--unreal --scope a", "require a database"),
        ("--db a --scope b --verify", "--scope conflicts"),
        ("--db a --scope b --unreal", "--scope conflicts"),
        ("--db a --verify --write", "not allowed with"),
        ("--db", "missing"),
        ("--db --write", "missing"),
        ("--db a --map-prefix b", "ABS=REL"),
        ("--db a --write=yes", "unknown option"),
        ("--db a DO_NOT_PRINT", "unknown option"),
    ] {
        let refusal = answer(line).err().unwrap_or_default();
        assert!(refusal.contains(reason) && !refusal.contains(SECRET), "{line}: {refusal}");
    }
    let Options { request, root, purpose } = answer("--db=a=b --db c --colcon d --map-prefix=/x=y=z --root r --write").unwrap();
    assert_eq!((request.databases, request.colcon), (vec!["a=b".into(), "c".into()], vec![PathBuf::from("d")]));
    assert_eq!((request.mappings, root, purpose), (vec![("/x".into(), "y=z".into())], "r".into(), Purpose::Write));
}

#[test]
fn only_a_session_for_writing_writes() {
    let project = Project::new();
    for purpose in [Purpose::Propose, Purpose::Verify] {
        let session = import_session::open(&project.root, "cpp", purpose).unwrap();
        assert!(session.write(POLICY, || Ok(())).is_err());
    }
    let other = import_session::open(&project.root, "csharp", Purpose::Write).err().unwrap();
    assert!(other.message.contains("\"csharp\" in `languages`"), "{other}");
    let mut session = import_session::open(&project.root, "cpp", Purpose::Write).unwrap();
    assert!(session.write("languages = 1\n", || Ok(())).is_err(), "an invalid policy");
    session.drift.insert("something to look at".into());
    assert!(session.write(&(POLICY.to_owned() + "# more\n"), || Ok(())).is_err());
    assert_eq!(project.policy(), POLICY);
    assert!(Config::parse(&[(FILES[0].to_owned(), POLICY.into())].into()).is_ok());
}

/// A project with one module and without any C++ policy.
fn unreal() -> Project {
    let project = Project::new();
    for path in ["src/a.cpp", "inc/secret.h", "other/a.h"] {
        fs::remove_file(project.root.join(path)).unwrap();
    }
    for (path, text) in [
        (FILES[0], "languages = [\"cpp\"]\n"),
        ("Core.uproject", "{\"Modules\":[{\"Name\":\"Core\",\"Type\":\"Runtime\"}]}"),
        ("Source/Core/Core.Build.cs", ""),
        ("Source/Core/x.cpp", ""),
    ] {
        project.put(path, text);
    }
    project.commit();
    project
}

impl Project {
    fn import(&self, words: &[&str], last: impl FnOnce()) -> FenceResult<Answer> {
        let args = ["--unreal", "--root", self.root.to_str().unwrap()].iter().chain(words).map(|&word| word.to_owned()).collect::<Vec<_>>();
        execute(&parse(&args)?, last)
    }

    fn modules(&self, words: &[&str], code: i32) -> Answer {
        let answer = self.import(words, || ()).unwrap();
        assert_eq!(answer.code, code, "{answer:?}");
        answer
    }
}

#[test]
fn the_modules_of_unreal_are_appended_once() {
    let project = unreal();
    let proposal = project.modules(&[], 0);
    assert!(says(&proposal, "UHT matching applies") && says(&proposal, "unread-build") && says(&proposal, "modules=1"));
    project.modules(&["--write"], 0);
    let adopted = project.policy();
    assert!(adopted.ends_with(&proposal.tables), "{adopted}");
    assert!(says(&project.modules(&["--write"], 0), "already matches"));
    project.commit();
    project.modules(&["--verify"], 0);

    let marker = proposal.tables.lines().next().unwrap();
    project.put(FILES[0], format!("{adopted}{marker}\n"));
    project.commit();
    assert!(says(&project.modules(&["--verify"], 1), "review inventory"));
    assert!(project.import(&["--write"], || ()).unwrap_err().message.contains("incompatible managed policy"));

    project.put(FILES[0], &adopted);
    project.put("Plugins/Content/Content.uplugin", "{}");
    project.commit();
    assert!(says(&project.modules(&["--verify"], 1), "review inventory"));
}

#[test]
fn a_header_of_unreal_that_ends_too_early_leaves_the_proposal_open() {
    let project = unreal();
    let policy = project.policy();
    project.put("Source/Core/Public/Core.h", "int a;\n/* no end\n#include \"Hidden.h\"\n");
    project.commit();
    for words in [&[][..], &["--write"], &["--verify"]] {
        let answer = project.modules(words, 1);
        assert!(says(&answer, "unreadable Source/Core/Public/Core.h:2: cpp-unterminated-comment") && says(&answer, "review unreadable"), "{answer:?}");
    }
    assert_eq!(project.policy(), policy);
    // A letter of an old encoding hides nothing.
    project.put("Source/Core/Public/Core.h", b"// \xe9\n");
    project.commit();
    assert!(says(&project.modules(&[], 0), "harmless Source/Core/Public/Core.h: invalid-utf8"));
    project.modules(&["--write"], 0);
    project.commit();
    project.modules(&["--verify"], 0);
}

#[test]
fn only_what_is_missing_is_appended_for_unreal() {
    let project = unreal();
    let tables = project.modules(&[], 0).tables;
    // The owner can have committed the comment already.
    project.put(FILES[0], format!("languages = [\"cpp\"]\n{}\n", tables.lines().next().unwrap()));
    project.modules(&["--write"], 0);
    let text = project.policy();
    assert_eq!(text.matches(unreal::MARK).count(), 1);
    let (start, end) = (text.find("[[layers.cpp.search]]").unwrap(), text.find("[[layers.forbid]]").unwrap());
    project.put(FILES[0], [&text[..start], &text[end..]].concat());
    project.modules(&["--write"], 0);
    let config = |text: &str| Config::parse(&[(FILES[0].to_owned(), text.as_bytes().to_vec())].into()).unwrap();
    assert!(config(&project.policy()) == config(&text));

    for (old, new, reason) in [
        ("uht_generated_headers = true", "uht_generated_headers = false", "incompatible managed policy"),
        ("external_headers = []", "external_headers = [\"Sdk/**\"]", "names other headers"),
        ("include_roots = [\"Source/Core\"]", "include_roots = [\"Source\"]", "stale managed tables"),
        ("KismetCompiler/**", "Kismet/**", "stale managed tables"),
    ] {
        let changed = text.replace(old, new);
        assert_ne!(changed, text);
        project.put(FILES[0], &changed);
        let message = project.import(&["--write"], || ()).unwrap_err().message;
        assert!(message.contains(reason), "{new}: {message}");
        assert_eq!(project.policy(), changed);
    }
}

#[test]
fn a_descriptor_that_changes_before_the_end_refuses_the_run() {
    for words in [&[][..], &["--write"]] {
        let project = unreal();
        let policy = project.policy();
        let change = || project.put("Core.uproject", "{\"Modules\":[]}");
        assert!(project.import(words, change).unwrap_err().message.contains("changed meanwhile"), "{words:?}");
        assert_eq!(project.policy(), policy);
    }
}

#[test]
fn a_clone_without_history_has_all_that_an_import_reads() {
    let project = unreal();
    project.modules(&["--write"], 0);
    project.commit();
    let clone = project.dir.join("shallow");
    let from = format!("file://{}", project.root.display());
    project.git(&["clone", "-q", "--depth", "1", &from, clone.to_str().unwrap()]);
    for words in [&[][..], &["--verify"]] {
        let args = ["--unreal", "--root", clone.to_str().unwrap()].iter().chain(words).map(|&word| word.to_owned()).collect::<Vec<_>>();
        assert_eq!(execute(&parse(&args).unwrap(), || ()).unwrap().code, 0, "{words:?}");
    }
}
