use super::*;
use crate::{authority::Config, custody::paths::matches_posix_glob, graph::sha256, resolvers::ctx::Read};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    sync::atomic::{AtomicU32, Ordering},
};

struct Nothing;

impl Read for Nothing {
    fn read(&self, _: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        unreachable!("a database is no file of the repository")
    }
}

struct Project {
    dir: PathBuf,
    session: Session,
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const CONFIG: &str = "schema = 1\nexclude_dirs = [\"vendor\"]\n";

impl Project {
    fn new<S: AsRef<str>>(files: &[S]) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!("gf-compdb-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let dir = std::env::temp_dir().canonicalize().unwrap().join(name);
        fs::create_dir_all(dir.join("repo")).unwrap();
        let files: Vec<String> = files.iter().map(|file| file.as_ref().to_owned()).collect();
        let session = Session::in_memory(
            dir.join("repo"),
            Config::parse(&[(".goodfence/config.toml".to_owned(), CONFIG.into())].into()).unwrap(),
            Listing::new(files.iter().zip(std::iter::repeat(0o100_644))),
            Box::new(Nothing),
        );
        Self { dir, session }
    }

    fn small() -> Self {
        Self::new(&["a.cpp", "inc/a.h", "two/b.h", "private/one.h", "sdk/z.h"])
    }

    fn write(&self, path: &str, rows: impl Into<Rows>) -> PathBuf {
        let path = self.dir.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, rows.into().0).unwrap();
        path
    }

    fn read(&self, databases: &[&Path], colcon: &[&Path]) -> Option<DBProposal> {
        self.ask(&Request { databases: owned(databases), colcon: owned(colcon), ..request() })
    }

    /// Wherever the test runs, the rows are those of a system without drives.
    fn ask(&self, request: &Request) -> Option<DBProposal> {
        read_as(&self.session, request, false).inspect_err(|err| assert!(err.message.starts_with("invalid or unstable"), "{err}")).ok()
    }

    /// `None` for a refusal.
    fn with(&self, rows: impl Into<Rows>, change: impl FnOnce(&mut Request)) -> Option<DBProposal> {
        let mut request = Request { databases: vec![self.write("commands.json", rows)], ..request() };
        change(&mut request);
        self.ask(&request)
    }

    fn run(&self, rows: impl Into<Rows>) -> Option<DBProposal> {
        self.with(rows, |_| {})
    }

    /// The exit code; 2 for a refusal.
    fn code(&self, rows: impl Into<Rows>) -> i32 {
        self.run(rows).map_or(2, |proposal| proposal.exit_code)
    }

    /// The profiles give each source file exactly the folders of its rows, by the reader of the policy.
    fn check_profiles(&self, proposal: &DBProposal) {
        let mut expanded = Vec::new();
        for profile in &proposal.profiles {
            let chain = [profile.quote_roots.clone(), profile.include_roots.clone(), profile.system_roots.clone()];
            let files = self.session.listing.files.keys().filter(|path| matches_posix_glob(path, &profile.from));
            expanded.extend(files.map(|path| (path.clone(), chain.clone())));
        }
        expanded.sort();
        assert_eq!(expanded, proposal.units);
        assert!(proposal.profiles.is_sorted_by(|a, b| a.id < b.id));
    }
}

struct Rows(Vec<u8>);

impl From<Vec<Value>> for Rows {
    fn from(rows: Vec<Value>) -> Self {
        Self(Value::Array(rows).to_string().into())
    }
}
impl From<Vec<u8>> for Rows {
    fn from(raw: Vec<u8>) -> Self {
        Self(raw)
    }
}
impl From<String> for Rows {
    fn from(raw: String) -> Self {
        Self(raw.into())
    }
}

fn owned(paths: &[&Path]) -> Vec<PathBuf> {
    paths.iter().map(|path| path.to_path_buf()).collect()
}

fn request() -> Request {
    Request { mappings: map("/remote", "."), ..Request::default() }
}

fn map(from: &str, to: &str) -> Vec<(String, String)> {
    vec![(from.into(), to.into())]
}

/// One row that compiles `file` with `options`.
fn row(file: &str, options: &[&str]) -> Value {
    let words: Vec<&str> = [&["clang++"], options, &[file]].concat();
    json!({"directory": "/remote", "file": file, "arguments": words})
}

fn line(command: &str) -> Value {
    json!({"directory": "/remote", "file": "a.cpp", "command": command})
}

/// `row` with other values for some keys.
fn but(mut row: Value, changes: Value) -> Value {
    row.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    row
}

fn count(pairs: &[(String, u32)], name: &str) -> u32 {
    pairs.iter().find(|(what, _)| what == name).map_or(0, |&(_, count)| count)
}

fn all(pairs: &[(String, u32)]) -> usize {
    pairs.iter().map(|&(_, count)| count as usize).sum()
}

fn chain(quote: &[&str], include: &[&str], system: &[&str]) -> Chain {
    [quote, include, system].map(|roots| roots.iter().map(|&root| root.to_owned()).collect())
}

/// Each row on its own is left to a person, for the reason `why` if it is given.
fn each_is_manual(project: &Project, rows: Vec<Value>, why: Option<&str>) {
    for bad in rows {
        let proposal = project.run(vec![row("a.cpp", &[]), bad.clone()]).unwrap_or_else(|| panic!("refused {bad}"));
        assert_eq!((proposal.exit_code, all(&proposal.manual)), (1, 1), "{bad}");
        assert_eq!(proposal.units, [("a.cpp".to_owned(), Chain::default())], "{bad}");
        assert!(why.is_none_or(|why| proposal.manual[0].0 == why), "{bad}: {:?}", proposal.manual);
    }
}

#[test]
fn packages_give_tables_that_a_later_look_can_check() {
    let files: Vec<String> = (0..257).map(|i| format!("src/{i:03}/a.cpp")).collect();
    let others: Vec<String> = files.iter().map(|path| path.replace("a.cpp", "b.cpp")).collect();
    let project = Project::new(&[&files[..], &others, &["inc/a.h".to_owned()]].concat());
    let mut with_folder: Vec<Value> = files.iter().map(|path| row(path, &["-Iinc"])).collect();
    with_folder.push(row(&files[0], &["-Iinc"]));
    let mut without: Vec<Value> = others.iter().map(|path| row(path, &[])).collect();
    without.push(row(&files[0], &[]));
    let a = project.write("colcon/z/compile_commands.json", with_folder.clone());
    let b = project.write("colcon/a/compile_commands.json", without);
    project.write("colcon/a/deeper/compile_commands.json", b"invalid".to_vec());
    project.write("colcon/compile_commands.json", b"invalid too".to_vec());
    let root = project.dir.join("colcon");

    let proposal = project.read(&[], &[&root]).unwrap();
    assert_eq!((proposal.exit_code, proposal.manual.len(), proposal.uncovered.len()), (0, 0, 0));
    project.check_profiles(&proposal);
    let id = format!("db-{}", &sha256(br#"[[],["inc"],[]]"#)[..20]);
    let tables: Vec<_> = proposal.profiles.iter().filter(|p| !p.include_roots.is_empty()).map(|p| (p.id.clone(), p.from.clone())).collect();
    assert_eq!(tables, [(format!("{id}-001"), files[..256].to_vec()), (format!("{id}-002"), files[256..].to_vec())]);
    assert_eq!(proposal.units.len(), 515);
    assert_eq!((count(&proposal.audits, "additional_variants"), count(&proposal.audits, "duplicates")), (1, 1));
    assert_eq!(project.read(&[&b, &a], &[]).unwrap().profiles, proposal.profiles);
    assert!(project.read(&[&a], &[&root]).is_none(), "one database twice");

    verify(&request(), &proposal).unwrap();
    with_folder.reverse();
    project.write("colcon/z/compile_commands.json", with_folder);
    assert!(verify(&request(), &proposal).is_err());
    let again = project.read(&[], &[&root]).unwrap();
    assert_eq!((&again.profiles, &again.units), (&proposal.profiles, &proposal.units));
    fs::create_dir(root.join("new-package")).unwrap();
    assert!(verify(&request(), &again).is_err());
    assert!(verify(&request(), &DBProposal::default()).is_err(), "nothing was read");
}

#[test]
fn folders_of_another_machine_are_mapped() {
    let project = Project::small();
    let options = ["-I../repo/inc", "-isystem/sdk", "-o", "a.o"];
    project.write("cmake/out/compile_commands.json", vec![but(row("../repo/a.cpp", &options), json!({"directory": ".."}))]);
    // The folder of the row counts from the folder of the database, whatever way leads there.
    let database = project.dir.join("cmake/out/../out/compile_commands.json");
    let local = project.ask(&Request { databases: vec![database], ..Request::default() }).unwrap();
    assert_eq!((local.exit_code, &local.units[0].1), (0, &chain(&[], &["inc"], &[])));

    let two = [map("/remote", "."), map("/builder/inc", "inc")].concat();
    let mapped = project.with(vec![row("/remote/./a.cpp", &["-I/builder/inc"])], |r| r.mappings = two).unwrap();
    assert_eq!(mapped.profiles, local.profiles);
    assert_eq!(project.code(vec![row("/remoteX/a.cpp", &["-I/remote/inc"])]), 1);
    let inside = format!("{}/inc", host_name(&project.session.root).unwrap());
    let bad = [
        ("/remote/child", "inc"), ("/remote", "two"), ("/remote", "."), ("/host", ".."), ("/a/../b", "."), (&inside, "."),
        ("/host", "a//b"), ("/x", ".git"), ("host", "."), ("/host", "i*"), ("/", "."), ("/host/", "."), ("/host", ""),
    ];
    for (from, to) in bad {
        let refused = project.with(vec![row("a.cpp", &[])], |r| r.mappings.extend(map(from, to)));
        assert!(refused.is_none(), "{from}={to}");
    }
}

#[test]
fn a_folder_that_the_listing_does_not_know_is_left_to_a_person() {
    let mut project = Project::new(&["a.cpp", "vendor/lib.h", "src/h.h"]);
    project.session.listing.blocked.insert("linked".into(), "symlink".into());
    // `/remote/../src` is `/src` of the build machine, and not the `src` of the repository.
    let folders = [
        ("build", "missing-root"), ("missing", "missing-root"), ("/remote/not-there", "missing-root"), ("src/h.h", "missing-root"),
        ("linked", "alias"), ("linked/../src", "alias"), ("/remote/../src", "escape"), ("src/h.h/..", "non-directory"),
    ];
    for (folder, why) in folders {
        each_is_manual(&project, vec![row("a.cpp", &[&format!("-isystem{folder}")])], Some(why));
    }
    assert_eq!(project.code(vec![row("a.cpp", &["-Ivendor", "-I."])]), 0);
}

#[test]
fn spellings_and_names_that_the_policy_cannot_hold() {
    let project = Project::new(&["a.cpp", "s*/test.cpp", "q?.C", "x[0].cc", "x.hpp", "!b.cpp", "case/y.h", "vendor/v.cpp"]);
    // A list from Windows is not read elsewhere: `C:/Path` and `c:/path` are one folder there, and nobody can look it up here.
    // With `/REMOTE` as a folder of the system, one of the repository would be left out without a word.
    let options = [
        ("-ICase", "alias"), ("-isystem/REMOTE/case", "alias"), ("-I//server", "path"), ("-IC:/path", "path"),
        ("-I../../../../", "escape"), ("-I/remote/.git", "metadata"),
    ];
    for (option, why) in options {
        each_is_manual(&project, vec![row("a.cpp", &[option])], Some(why));
    }
    for file in ["s*/test.cpp", "q?.C", "x[0].cc", "!b.cpp", "x.hpp", "missing.c", "/outside.cpp", "vendor/v.cpp"] {
        let proposal = project.run(vec![row(file, &[])]).unwrap();
        assert_eq!((proposal.exit_code, count(&proposal.manual, "unbound-tu"), proposal.units.len()), (1, 1, 0), "{file}");
    }
}

/// What Windows reads in a list with `rows`. The repository lies in `C:\Work\Repo`.
fn on_windows(project: &Project, rows: Vec<Value>) -> DBProposal {
    let request = Request { databases: vec![project.write("windows.json", rows)], mappings: map(r"C:\Work\Repo", "."), ..Request::default() };
    read_as(&project.session, &request, true).unwrap()
}

/// One row of Windows that compiles `a.cpp`, from a folder beside the repository.
fn windows_row(program: &str, options: &[&str]) -> Value {
    let words: Vec<&str> = [&[program], options, &["-c", r"C:\Work\Repo\a.cpp"]].concat();
    json!({"directory": "C:/Work/build", "file": r"C:\Work\Repo\a.cpp", "arguments": words})
}

#[test]
fn windows_finds_a_folder_by_every_spelling_of_its_path() {
    let project = Project::new(&["a.cpp", "Inc/\u{e9}/a.h", "two/b.h"]);
    for (option, folder) in [
        (r"-IC:\Work\Repo\Inc", "Inc"), ("-IC:/Work/Repo/Inc", "Inc"), (r"-Ic:\WORK/repo\inc", "Inc"), (r"-I..\Repo\Inc\.", "Inc"),
        (r"-I\Work\Repo\two", "two"), ("-I/work/repo", "."), ("-IC:/Work/Repo/Inc/../TWO", "two"), ("-IC:/Work/Repo/inc/\u{c9}", "Inc/\u{e9}"),
    ] {
        let proposal = on_windows(&project, vec![windows_row(r"C:\Program Files\LLVM\bin\clang++.exe", &[option])]);
        assert_eq!(proposal.units, [("a.cpp".to_owned(), chain(&[], &[folder], &[]))], "{option}: {:?}", proposal.manual);
        assert_eq!(proposal.exit_code, 0);
    }
    let relative = json!({"directory": r"C:\Work\Repo\two", "file": "../A.cpp", "command": r#"clang++ "-I../Inc" -DP=\"C:\x\" -c ..\a.cpp"#});
    assert_eq!(on_windows(&project, vec![relative]).units, [("a.cpp".to_owned(), chain(&[], &["Inc"], &[]))]);
}

#[test]
fn the_options_of_cl_give_the_folders() {
    let project = Project::small();
    let cmake = r#"C:\PROGRA~1\VC\bin\cl.exe  /nologo /TP -DWIN32 /D_WINDOWS "/DNAME=a b" -IC:\Work\Repo\inc /I "C:\Work\Repo\two"
        -external:I"C:\Work\Repo\sdk" /external:IC:\SDK\ucrt -external:W0 /EHsc /Ob0 /Od /RTC1 -std:c++20 -MDd -Zi /W4 /wd4996 /MP8 /Zc:inline
        /showIncludes /FoCMakeFiles\app.dir\a.cpp.obj /FdCMakeFiles\app.dir\ /FS -c C:\Work\Repo\a.cpp"#;
    let command = cmake.split_whitespace().collect::<Vec<_>>().join(" ");
    let row = json!({"directory": "C:/Work/build", "file": "C:/Work/Repo/a.cpp", "command": command});
    let proposal = on_windows(&project, vec![row]);
    assert_eq!((proposal.exit_code, &proposal.manual[..]), (0, &[][..]));
    assert_eq!(proposal.units, [("a.cpp".to_owned(), chain(&[], &["inc", "two"], &["sdk"]))]);
    assert_eq!((count(&proposal.audits, "host-system"), count(&proposal.audits, "definition")), (1, 3));
    let clang = on_windows(&project, vec![windows_row("CLANG-CL.EXE", &["/I", r"C:\Work\Repo\inc", "/U", "X", r"-imsvcC:\Work\Repo\sdk"])]);
    assert_eq!(clang.units, [("a.cpp".to_owned(), chain(&[], &["inc"], &["sdk"]))]);
}

#[test]
fn what_windows_could_read_differently_is_left_to_a_person() {
    let project = Project::small();
    for (program, options, why) in [
        ("cl", &[r"/I\\server\share\inc"][..], "network-path"), ("cl", &[r"/I\\?\C:\Work\Repo\inc"], "device-path"),
        ("cl", &["/I//./C:/inc"], "device-path"), ("clang++", &["-IC:inc"], "path"), ("clang++", &["-IC:/Work/Repo/inc."], "path"),
        ("clang++", &["-IC:/Work/Repo/inc::$DATA"], "expansion"), ("clang++", &["-IC:/Work/Repo/inc:x"], "path"),
        ("clang++", &["-IC:/../inc"], "escape"), ("cl", &[r"@C:\Work\build\a.rsp"], "response-file"), ("cl", &["/IC:/SDK"], "external-root"),
        ("cl", &["/external:Ic:/WORK"], "external-root"), ("cl", &["/external:IC:/WORKRE~1/inc"], "short-name"),
        ("cl", &["/external:IC:/Work/Repo/sdk", "/IC:/Work/Repo/inc"], "mixed-external"), ("cl", &["/IC:/Work/Repo/gone"], "missing-root"),
        ("cl", &["/TC"], "dialect"), ("cl", &["/FIx.h"], "unsupported-option"), ("cl", &["/X"], "unsupported-option"),
        ("cl", &["/Yux.h"], "unsupported-option"), ("cl", &["/i", "inc"], "unsupported-option"), ("cl", &["/I", "/DX"], "unsupported-option"),
        ("clang++", &["-Xclang", "-Iinc"], "unsupported-option"), ("CC=/x/cl", &[], "driver"), ("link", &[], "driver"),
        (r"C:\LLVM\CLANG_~1.EXE", &[], "short-name"),
    ] {
        let proposal = on_windows(&project, vec![windows_row(program, options)]);
        let expected = BTreeMap::from([("no-coverage".to_owned(), 1), (why.to_owned(), 1)]);
        assert_eq!(proposal.manual.into_iter().collect::<BTreeMap<_, _>>(), expected, "{program} {options:?}");
    }
    // Two folders of the repository that Windows cannot tell apart.
    let twins = Project::new(&["a.cpp", "inc/a.h", "INC/b.h"]);
    assert!(on_windows(&twins, vec![windows_row("cl", &["/IC:/Work/Repo/Inc"])]).manual.contains(&("alias".to_owned(), 1)));
}

#[test]
fn a_command_of_windows_with_too_many_words_refuses_the_file() {
    let project = Project::small();
    let code = |words: usize| {
        let command = format!("cl {} a.cpp", "/c ".repeat(words - 2));
        let database = project.write("long.json", vec![json!({"directory": "C:/Work/Repo", "file": "a.cpp", "command": command})]);
        let request = Request { databases: vec![database], mappings: map("C:/Work/Repo", "."), ..Request::default() };
        read_as(&project.session, &request, true).map_or(2, |proposal| proposal.exit_code)
    };
    assert_eq!((code(4096), code(4097)), (0, 2));
}

#[test]
fn a_command_line_of_windows_is_split_as_the_c_runtime_does() {
    let words = |line: &str| windows::split(line).ok();
    for (line, expected) in [
        (r#"cl "a b"\c  d\"#, &["cl", r"a b\c", r"d\"][..]), (r#"a\\\"b c"#, &[r#"a\"b"#, "c"]), (r#""a b\\" c"#, &[r"a b\", "c"]),
        ("-DX=\"\" \"\"\tb", &["-DX=", "", "b"]), (r#""a&b;(c)" d;(e)"#, &["a&b;(c)", "d;(e)"]),
    ] {
        assert_eq!(words(line).unwrap(), expected, "{line}");
    }
    for bad in ["\"a", r#""a\""#, r#""a""b""#, "a'b'", "a&b", "a|b", "%A%", "\"%A%\"", "$A", "a^b", "a\nb"] {
        assert_eq!(words(bad), None, "{bad}");
    }
}

#[test]
fn full_paths_of_this_system_are_read() {
    let project = Project::small();
    // Rust writes `\\?\` before a full path of Windows, and no build tool does.
    let place = |path: &str| project.session.root.join(path).to_str().unwrap().trim_start_matches(r"\\?\").to_owned();
    let words = ["clang++".into(), format!("-I{}", place("inc")), place("a.cpp")];
    let database = project.write("full.json", vec![json!({"directory": place("two"), "file": place("a.cpp"), "arguments": words})]);
    let proposal = read(&project.session, &Request { databases: vec![database], ..Request::default() }).unwrap();
    assert_eq!((proposal.exit_code, proposal.units), (0, vec![("a.cpp".to_owned(), chain(&[], &["inc"], &[]))]));
}

#[test]
fn a_list_from_windows_is_named_on_another_system() {
    let project = Project::small();
    for row in [windows_row("cl", &[]), row("a.cpp", &["-IC:/path"]), but(row("a.cpp", &[]), json!({"directory": r"\\server\share"}))] {
        let proposal = project.run(vec![row]).unwrap();
        assert_eq!((proposal.exit_code, count(&proposal.manual, "path"), count(&proposal.audits, "windows-path")), (1, 1, 1));
    }
}

#[test]
fn patterns_are_as_few_as_possible_and_a_scope_limits_them() {
    let files = ["src/a.cpp", "src/b.cpp", "src/deep/d.cpp", "src/deep/e.cpp", "a.C", "b.C", "src/t.cc", "z.cc"];
    let project = Project::new(&[&files[..], &["src/test.h", "src/deep/k.hpp", "vendor/excluded.cpp"]].concat());
    let rows: Vec<Value> = files.iter().map(|path| row(path, &[if path.contains("/deep/") { "-Isrc" } else { "-I." }])).collect();
    let proposal = project.run(rows.clone()).unwrap();
    assert_eq!(proposal.exit_code, 0);
    project.check_profiles(&proposal);
    let mut found: Vec<_> = proposal.profiles.iter().map(|p| (p.include_roots[0].as_str(), p.from.join(" "))).collect();
    found.sort();
    assert_eq!(found, [(".", "**/*.C **/*.cc src/*.cpp".to_owned()), ("src", "src/deep/**/*.cpp".to_owned())]);

    let scopes = |patterns: &[&str]| patterns.iter().map(|&pattern| pattern.to_owned()).collect::<Vec<_>>();
    let mut more = rows.clone();
    more.push(row("z.cc", &["-unknown"]));
    let scoped = project.with(more, |r| r.scopes = scopes(&["src/a.cpp", "src/b.cpp"])).unwrap();
    assert_eq!((scoped.exit_code, &scoped.profiles[0].from[..], count(&scoped.audits, "outside-scope")), (0, &["src/*.cpp".to_owned()][..], 7));
    project.check_profiles(&scoped);

    let missing = project.run(rows[..7].to_vec()).unwrap();
    assert_eq!((missing.exit_code, &missing.uncovered[..]), (1, &["z.cc".to_owned()][..]));
    project.check_profiles(&missing);
    let code = |rows: &[Value], change: &dyn Fn(&mut Request)| project.with(rows.to_vec(), change).map_or(2, |p| p.exit_code);
    assert_eq!(code(&rows, &|r| r.scopes = scopes(&["other/**"])), 1);
    assert_eq!(code(&rows, &|r| r.scopes = scopes(&["src/***"])), 2);
    assert_eq!(code(&rows, &|r| (r.scopes, r.unreal) = (scopes(&["src/**"]), true)), 2);
    // A row outside the scope can be odd, but not broken.
    let with = |bad: Value| [&rows[..], &[bad]].concat();
    assert_eq!(code(&with(but(row("z.cc", &[]), json!({"other": 1}))), &|r| r.scopes = scopes(&["src/**"])), 0);
    assert_eq!(code(&with(row("absent.cpp", &[])), &|r| r.scopes = scopes(&["src/**"])), 1);
    assert_eq!(code(&with(but(row("z.cc", &[]), json!({"output": 3}))), &|r| r.scopes = scopes(&["src/**"])), 2);
    assert_eq!(code(&with(row("z.cc", &[&format!("-I/{}", "x".repeat(4096))])), &|r| r.scopes = scopes(&["src/**"])), 2);
}

#[test]
fn known_options_give_the_folders_and_no_name_from_outside() {
    let project = Project::small();
    let mut options: Vec<&str> = "-iquote private -Itwo -I inc -I./two -isystem/remote/sdk -isystem/external/secret \
        --sysroot=/external/SDK -o /tmp/here.o -MFdeps -MT goal -MQgoal -U _ABC -DSECRET=hidden -D _EMPTY= -arch arm64 \
        -mmacosx-version-min=10.14.1 -x c++ -std=gnu++2b".split_whitespace().collect();
    options.extend("-c -S -E -pipe -pthread -fPIC -fpic -fPIE -fpie -fexceptions -fno-exceptions -frtti -fno-rtti \
        -ffunction-sections -fdata-sections -MD -MMD -MP -w -Wall -Wextra -Werror -Wpedantic -pedantic -g -g0 -g1 -g2 \
        -g3 -ggdb -O0 -O1 -O2 -O3 -Os -Oz -Og -Ofast".split_whitespace());
    let mut good = row("a.cpp", &options);
    good["arguments"][0] = "/tool/clang++-19.1.0".into();
    let proposal = project.run(vec![good]).unwrap();
    assert_eq!(proposal.exit_code, 0);
    assert_eq!(proposal.units, [("a.cpp".to_owned(), chain(&["private"], &["two", "inc"], &["sdk"]))]);
    let seen = [("definition", 3), ("repeated-root", 1), ("host-system", 1), ("host-sdk", 1), ("arch", 1), ("macos-min", 1)];
    assert!(seen.iter().all(|&(what, times)| count(&proposal.audits, what) == times), "{:?}", proposal.audits);
    assert!(proposal.examples.contains(&("host-system".to_owned(), sha256(b"/external/secret")[..20].to_owned())));
    let shown = format!("{:?}", DBProposal { inputs: Vec::new(), ..proposal });
    assert!(["hidden", "SECRET", "/external", "clang", "tool/"].iter().all(|part| !shown.contains(part)));
    // CMake writes a folder of the system as a word of its own.
    for sdk in [&["-isystem", "/opt/x/include"][..], &["-I", "/remote/inc", "-iquote", "/remote/private", "-isystem", "/opt/x"]] {
        assert_eq!(project.code(vec![row("a.cpp", sdk)]), 0, "{sdk:?}");
    }
    for sdk in [&["-isysroot", "/Developer/SDK"][..], &["-isysroot/SDK"], &["--sysroot", "/SDK"]] {
        assert_eq!(project.code(vec![row("a.cpp", sdk)]), 0, "{sdk:?}");
    }
}

#[test]
fn every_other_option_is_left_to_a_person() {
    let project = Project::small();
    let options = "-working-directory other|-working-directory=.|-I-|-I=inc|-isystem=inc|-idirafter inc|-iprefix inc|\
        -iwithprefix inc|-Finc|-iframework inc|-ivfsoverlay foo|-fmodule-map-file=x|-nostdinc|--config=x|-specs=x|-Wp,-Iinc|\
        -Xclang -Wall|-Xpreprocessor -Wall|-fplugin=module|-include foo|-include-pch foo|-imacros foo|@file|/I|/Iinc|\
        /external:Iinc|-includefoo|-I inc -iquote inc|-I -c|-I@file|-I=.|-I-D|-fembed-dir=inc|\
        -isystem/sdk -isystemsdk|-I/elsewhere|-iquote/elsewhere|-isysroot inc|-isysroot/remote/inc|\
        --sysroot=inc|--sysroot /sdk --sysroot /sdk|-isysroot=/sdk|-oobj|-MF-obj|-o -c|-MT @file|-MQ=bad|-D9|-UFOO=1|\
        -DCOUNT()|-D -c|-arch mips|-std=c17|-std=gnu++29|-std=c++20-extra|-x c|-mmacosx-version-min=1.2.3.4|\
        --|-|extra.cpp|a.cpp|-I|-D|-MT|-MF|-o|-U|-isystem";
    let mut rows: Vec<Value> = options.split('|').map(|words| row("a.cpp", &words.split_whitespace().collect::<Vec<_>>())).collect();
    let programs = ["env", "ccache", "sccache", "distcc", "cl", "clang-cl", "clang-1x", "gcc-١", "gcc-", "CC", "wrapper", "CC=/bin/cc"];
    rows.extend(programs.map(|program| but(row("a.cpp", &[]), json!({"arguments": [program, "a.cpp"]}))));
    for words in [json!(["cc", "-I"]), json!(["cc", "other.cpp"]), json!(["cc", "-o", "a.cpp"]), json!(["cc", "-I", "", "a.cpp"])] {
        rows.push(but(row("a.cpp", &[]), json!({"arguments": words})));
    }
    rows.push(but(row("a.cpp", &[]), json!({"other": 12})));
    each_is_manual(&project, rows, None);
    for program in ["cc", "c++", "gcc", "g++", "clang", "clang++", "gcc-13", "clang-19.1"] {
        assert_eq!(project.code(vec![but(row("a.cpp", &[]), json!({"arguments": [program, "a.cpp"]}))]), 0, "{program}");
    }
    let swallowed = row("a.cpp", &["-isystem/", "-Iinc"]);
    each_is_manual(&project, vec![swallowed], Some("external-root"));
}

#[test]
fn only_an_option_that_can_move_the_search_is_left_to_a_person_and_by_its_name() {
    let project = Project::small();
    // From the groups of the manuals: warnings, language, code, optimization, debugging, machine, linker, output.
    let options = "-march=native|-mavx2|-m64|-mllvm -inline-threshold=9|-fvisibility=hidden|-fdiagnostics-color=always|-fopenmp|\
        -fsanitize=address,undefined|-fno-strict-aliasing|-ffile-prefix-map=/a=b|-fno-modules|-fno-ms-compatibility|-flto=auto|-Werror=all|\
        -Wno-unused|-Wl,-rpath,/x|-O4|-gdwarf-5|-gsplit-dwarf|-ansi|-pedantic-errors|-save-temps|-static|-shared|-lm|-l m|-L/x|\
        --param max-inline=1|--param=x=1|-Xlinker --as-needed|-Rpass=inline|-MG|-MJ a.json|-Qunused-arguments";
    for option in options.split('|') {
        let proposal = project.run(vec![row("a.cpp", &option.split_whitespace().collect::<Vec<_>>())]).unwrap();
        assert_eq!((proposal.exit_code, &proposal.options[..]), (0, &[][..]), "{option}");
    }
    for (option, name) in [
        ("-nostdinc++", "-nostdinc++"), ("-idirafter inc", "-idirafter"), ("-stdlib=libc++", "-stdlib="), ("--gcc-toolchain=/x/y", "--gcc-toolchain="),
        ("-B/x/secret", "-B"), ("-F/x", "-F"), ("-Wp,-DKEY=secret", "-Wp,-DKEY="), ("-Xclang -fmodules", "-Xclang -fmodules"),
        ("-fmodules", "-fmodules"), ("-fmodule-map-file=/x/secret", "-fmodule-map-file="), ("-fplugin=/x/secret.so", "-fplugin="),
        ("-fms-compatibility", "-fms-compatibility"), ("-gcc-toolchain /x", "-gcc-toolchain"), ("--target=arm-none-eabi", "--target="),
        ("-DKEY()=secret", "-DKEY()="), ("-unheard-of", "-unheard-of"), ("-arch mips", "-arch mips"), ("-Xlinker", "a.cpp"),
    ] {
        let proposal = project.run(vec![row("a.cpp", &option.split_whitespace().collect::<Vec<_>>())]).unwrap();
        if name.starts_with('-') {
            assert_eq!((proposal.exit_code, &proposal.options[..]), (1, &[name.to_owned()][..]), "{option}");
        } else {
            assert!(proposal.manual.contains(&("missing-source".to_owned(), 1)), "{option}: {:?}", proposal.manual);
        }
    }
    let scoped = project.with(vec![row("a.cpp", &["-nostdinc"])], |r| r.scopes = vec!["other/**".to_owned()]).unwrap();
    assert_eq!(scoped.options, [""; 0], "a row outside the scope");
}

#[test]
fn a_command_line_counts_only_where_every_shell_agrees() {
    let project = Project::small();
    let good = [
        line(r#"  cl'ang++' -DSTR="a;b" -D'A=foo bar' -o "foo bar" a'.cpp'  "#),
        row("a.cpp", &["-DVALUE=a;b * 'c'"]),
        line("cc '-DX=*?[]{}<>!' a.cpp"),
    ];
    assert_eq!(project.code(good.to_vec()), 0);
    let mut bad: Vec<Value> = ";|&<>()*?[]{}!#~".chars().map(|c| line(&format!("cc -DA={c} a.cpp"))).collect();
    bad.extend(["$(pwd)", "$HOME", "`", "\\", "unbalanced\""].map(|text| line(&format!("cc -DSTR=\"{text}\" a.cpp"))));
    bad.push(line("cc 'a.cpp"));
    each_is_manual(&project, bad, Some("shell"));
    each_is_manual(&project, vec![line("cc -o '' a.cpp"), line("A=1 clang a.cpp"), line("  ")], None);
    each_is_manual(&project, [r"C:\win", "$pwd", "`"].map(|value| row("a.cpp", &[&format!("-DX={value}")])).to_vec(), Some("expansion"));
}

#[test]
fn the_language_of_a_file_comes_from_its_ending() {
    let project = Project::new(&["a.c", "b.C", "c.CXXM", "d.c++", "e.ixx"]);
    let good = [
        row("a.c", &["-x", "c", "-std=gnu2x"]), row("b.C", &["-std=c++03", "-x", "c++"]), row("c.CXXM", &["-std=gnu++2c"]),
        row("d.c++", &[]), row("e.ixx", &[]),
    ];
    assert_eq!(project.code(good.to_vec()), 0);
    for bad in [row("a.c", &["-x", "c++"]), row("b.C", &["-std=c17"]), row("a.c", &["-std=c++17"])] {
        let proposal = project.run([&good[..], &[bad]].concat()).unwrap();
        assert_eq!(proposal.manual, [("dialect".to_owned(), 1)]);
    }
}

#[test]
fn unreal_puts_known_headers_before_a_file() {
    let mut project = Project::new(&["a.cpp", "App.uproject", "Plugins/Tools/P/P.uplugin", "Source/M/M.Build.cs", "vendor/Definitions.Owned.h"]);
    let options = [
        "-include", "/External/Definitions.Engine.h", "-include", "Intermediate/Build/Host/Definitions.M.h",
        "-include", "/remote/Plugins/Tools/P/Intermediate/Build/SharedPCH.N.generated.h", "-include", "/External/SharedPCH.Tools-2.h",
    ];
    let good = row("a.cpp", &options);
    let unreal = |project: &Project, rows: Vec<Value>| project.with(rows, |r| r.unreal = true).unwrap();
    let proposal = unreal(&project, vec![good.clone()]);
    assert_eq!((proposal.exit_code, count(&proposal.audits, "forced-header")), (0, 4));
    assert_eq!(proposal.units, [("a.cpp".to_owned(), Chain::default())]);
    assert_eq!(project.code(vec![good.clone()]), 1, "not an Unreal project");
    let mut bad = vec![
        row("a.cpp", &[&options[..], &options[..2]].concat()), row("a.cpp", &["-include-pch", options[1]]),
        row("a.cpp", &[&format!("-include{}", options[1])]), row("a.cpp", &["@clang.rsp"]), row("a.cpp", &["-include"]),
    ];
    let headers = "Definitions.M.h|Intermediate/Definitions.M.h|Source/M/Intermediate/Build/Definitions.M.h|/host/../Definitions.M.h|\
        /host/Definitions.Owned.h|/host/Definitions..h|/host/Definitions.Q.hpp|/host/Other.M.h|/host/SharedPCH.123+.h|\
        /host/definitions.Q.h|../External/SharedPCH.M.h|Intermediate/Build/../Build/Definitions.M.h|\
        /remote/vendor/Definitions.Owned.h|@header.rsp";
    bad.extend(headers.split('|').map(|header| row("a.cpp", &["-include", header])));
    for bad in bad {
        let proposal = unreal(&project, vec![row("a.cpp", &[]), bad.clone()]);
        assert_eq!((proposal.exit_code, all(&proposal.manual)), (1, 1), "{bad}");
    }
    project.session.listing.blocked.insert("Intermediate".into(), "symlink".into());
    assert_eq!(unreal(&project, vec![good]).exit_code, 1);
}

#[cfg(unix)]
#[test]
fn links_sockets_and_foreign_files_are_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let project = Project::small();
    let database = project.write("colcon/package/compile_commands.json", vec![row("a.cpp", &[])]);
    let root = project.dir.join("colcon");
    let alias = project.dir.join("alias");
    assert_eq!(project.read(&[&database], &[]).unwrap().exit_code, 0);
    assert_eq!(project.read(&[], &[&root]).unwrap().exit_code, 0);
    assert!(project.read(&[&database, &database], &[]).is_none(), "twice");
    assert!(project.read(&[], &[&root, &root]).is_none(), "folder twice");
    assert!(project.read(&[&alias], &[]).is_none(), "missing");
    assert!(project.read(&[&root], &[]).is_none(), "a folder");

    symlink(&database, &alias).unwrap();
    assert!(project.read(&[&alias], &[]).is_none(), "link to the file");
    fs::remove_file(&alias).unwrap();
    symlink(&root, &alias).unwrap();
    assert!(project.read(&[&alias.join("package/compile_commands.json")], &[]).is_none(), "link to a folder above");
    assert!(project.read(&[&alias.join("../colcon/package/compile_commands.json")], &[]).is_none(), "`..` behind a link");
    assert!(project.read(&[], &[&alias]).is_none());
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&database, &alias).unwrap();
    assert!(project.read(&[&database], &[]).is_none(), "a second name");
    fs::remove_file(&alias).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(&alias).unwrap();
    assert!(project.read(&[&alias], &[]).is_none(), "a socket");

    let mode = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    mode(&database, 0o666);
    assert!(project.read(&[&database], &[]).is_none(), "everyone can write the file");
    mode(&database, 0o664);
    mode(&root, 0o777);
    assert!(project.read(&[&database], &[]).is_none(), "everyone can write a folder above");
    mode(&root, 0o775);
    assert_eq!(project.read(&[&database], &[]).unwrap().exit_code, 0, "a group may write");

    for (name, what) in [("link", "a link beside the packages"), ("bad\nname", "a name with a line break")] {
        let path = root.join(name);
        if name == "link" { symlink(database.parent().unwrap(), &path).unwrap() } else { fs::create_dir(&path).unwrap() }
        assert!(project.read(&[], &[&root]).is_none(), "{what}");
        if name == "link" { fs::remove_file(&path).unwrap() } else { fs::remove_dir(&path).unwrap() }
    }
    fs::rename(&database, project.dir.join("moved")).unwrap();
    symlink(project.dir.join("moved"), &database).unwrap();
    assert!(project.read(&[], &[&root]).is_none(), "a link as the database of a package");
}

#[test]
fn a_change_of_the_inputs_is_seen() {
    let project = Project::small();
    let root = project.dir.join("colcon");
    project.write("colcon/pkg/deeper/compile_commands.json", vec![row("a.cpp", &[])]);
    let empty = project.read(&[], &[&root]).unwrap();
    assert_eq!((empty.exit_code, count(&empty.manual, "empty-discovery")), (1, 1));
    let database = project.write("colcon/pkg/compile_commands.json", vec![row("a.cpp", &[])]);
    assert!(verify(&request(), &empty).is_err(), "a new database");
    let proposal = project.read(&[], &[&root]).unwrap();
    assert_eq!(proposal.exit_code, 0);
    verify(&request(), &proposal).unwrap();
    // The same bytes in another file.
    fs::rename(project.write("new.json", vec![row("a.cpp", &[])]), &database).unwrap();
    let error = verify(&request(), &proposal).unwrap_err();
    assert_eq!(error.message, format!("compilation database inputs changed: {}: a file that changed", root.display()));

    // The same file below another folder of the same name.
    let database = project.write("parent/pkg/db", vec![row("a.cpp", &[])]);
    let proposal = project.read(&[&database], &[]).unwrap();
    fs::rename(project.dir.join("parent"), project.dir.join("old")).unwrap();
    fs::create_dir(project.dir.join("parent")).unwrap();
    fs::rename(project.dir.join("old/pkg"), project.dir.join("parent/pkg")).unwrap();
    assert!(verify(&request(), &proposal).is_err());
}

#[test]
fn a_refusal_names_the_file_and_the_cause() {
    let project = Project::small();
    let good = project.write("good.json", vec![row("a.cpp", &[])]);
    let secret = json!({"directory": "/remote", "file": "a.cpp", "command": "clang++ -DKEY=DO_NOT_PRINT a.cpp", "output": 1});
    let whole = project.write("whole.json", vec![row("a.cpp", &["-DKEY=DO_NOT_PRINT"])]);
    let text = fs::read(&whole).unwrap();
    let cut = project.write("cut.json", text[..text.len() - 3].to_vec());
    let bad_row = project.write("row.json", vec![row("a.cpp", &[]), secret]);
    let gone = project.dir.join("gone.json");
    let folder = project.dir.join("no-folder");
    for (database, cause) in [
        (&gone, "a database that is not there"),
        (&cut, "a row that is too long or has no end"),
        (&bad_row, "row 2: a path of a row that is no text or too long"),
        (&good, "one database twice"),
    ] {
        let wanted = Request { databases: vec![good.clone(), database.clone()], ..request() };
        let message = read(&project.session, &wanted).unwrap_err().message;
        assert_eq!(message, format!("invalid or unstable compilation database input: {}: {cause}", database.display()));
    }
    let wanted = Request { databases: vec![good], colcon: vec![folder.clone()], ..request() };
    let message = read(&project.session, &wanted).unwrap_err().message;
    assert!(message.contains(&format!("input: {}: ", folder.display())), "{message}");
}

#[test]
fn broken_json_refuses_the_whole_file() {
    let project = Project::small();
    let good = row("a.cpp", &[]).to_string();
    let mut bad: Vec<Vec<u8>> = ["\u{feff}[]", "{}", "[] []", "[1]", "[\u{b}]", "[,{}]", "[{},]", "", "[", "null"].map(|text| text.into()).to_vec();
    bad.push("[]".repeat(100).into());
    bad.push(format!("[{good} {good}]").into());
    bad.push(format!("[{good}] x").into());
    bad.push(format!("[{good},]").into());
    let deep = format!(r#"{{"x":{}{}}}"#, "[".repeat(31), "]".repeat(31));
    let long = format!(r#"{{"x":"{}"}}"#, "a".repeat(256 << 10));
    let rows = [
        &deep, &long, r#"{"x":{]"#, r#"{"x":"a\q"}"#, r#"{"x":"\u123g"}"#, r#"{"x":01}"#, r#"{"x":true false}"#, r#"{"x":[0,]}"#,
        r#"{"x":0,}"#, r#"{"x":"unclosed}"#, "[]", "null", "{}",
    ];
    bad.extend(rows.map(|row| format!("[{good},{row}]").into()));
    let before = good.strip_suffix('}').unwrap();
    for extra in [
        r#""file":"a.cpp""#, r#""f\u0069le":"a.cpp""#, r#""meta":{"k":1,"k":2}"#, r#""x":NaN"#, r#""x":-Infinity"#, r#""x":1e999"#,
        r#""x":"\ud800""#, r#""x":"\udc00""#, r#""x":"\u200b""#, r#""x":["\u007f"]"#, r#""\u0001":0"#, r#""x":"\n""#, r#""x":[{"\u200b":1}]"#,
    ] {
        bad.push(format!("[{good},{before},{extra}}}]").into());
    }
    bad.push([b"[", before.as_bytes(), b",\"x\":\"\xff\"}]"].concat());
    bad.push([b"[", before.as_bytes(), b",\"x\":\"\0\"}]"].concat());
    for data in bad {
        assert_eq!(project.code(data.clone()), 2, "{}", String::from_utf8_lossy(&data[..data.len().min(300)]));
    }
    let nested = format!(r#"[{before},"x":{}{}}}]"#, "[".repeat(30), "]".repeat(30));
    assert_eq!(project.code(nested), 1, "deep enough is only an unknown key");
    assert_eq!(project.code(format!(r#"[{before},"x":"\ud83d\ude00"}}]"#)), 1, "two halves are one character");
}

#[test]
fn a_row_keeps_brackets_in_text_and_ends_at_the_limit() {
    let project = Project::small();
    let first = but(row("a.cpp", &[]), json!({"output": "[]{}\"\\,\\\\\"尾"})).to_string();
    let second = row("a.cpp", &[]).to_string();
    let inner = second.strip_suffix('}').unwrap();
    let full = format!("{inner}{}}}", " ".repeat((256 << 10) - second.len()));
    assert_eq!(full.len(), 256 << 10);
    assert_eq!(project.code(format!(" \n[ \t{first},\n {full}] \r")), 0);
    assert_eq!(project.code(format!("[{} }}]", full.strip_suffix('}').unwrap())), 2);
}

#[test]
fn rows_need_their_keys_with_the_right_kind() {
    let project = Project::small();
    let changes = [
        json!({"command": "cc a.cpp"}), json!({"arguments": []}), json!({"arguments": [""]}), json!({"arguments": [1]}), json!({"arguments": ["cc", null]}),
        json!({"arguments": "cc a.cpp"}), json!({"arguments": null}), json!({"directory": false}), json!({"file": ""}), json!({"output": 123}), json!({"output": null}),
    ];
    let mut bad: Vec<Value> = changes.map(|change| but(row("a.cpp", &[]), change)).to_vec();
    bad.extend([json!({}), line(""), json!({"directory": "/remote", "file": "a.cpp"}), json!({"file": "a.cpp", "command": "cc a.cpp"})]);
    for bad in bad {
        assert_eq!(project.code(vec![row("a.cpp", &[]), bad.clone()]), 2, "{bad}");
    }
    assert_eq!(project.code(vec![but(row("a.cpp", &[]), json!({"output": ""}))]), 0);
}

#[test]
fn calls_and_paths_end_at_their_limits() {
    let project = Project::small();
    let words = |count: usize| {
        let words = [vec!["cc", "a.cpp"], vec!["-w"; count - 2]].concat();
        json!({"arguments": words})
    };
    assert_eq!(project.code(vec![but(row("a.cpp", &[]), words(4096))]), 0);
    assert_eq!(project.code(vec![but(row("a.cpp", &[]), words(4097))]), 2);
    assert_eq!(project.code(vec![line(&format!("cc a.cpp{}", " -w".repeat(4095)))]), 2);
    let longest = format!("cc a.cpp -DV={}", "é".repeat((65536 - 13) / 2));
    let longest = format!("{longest}{}", " ".repeat(65536 - longest.len()));
    assert_eq!(project.code(vec![line(&longest)]), 0);
    assert_eq!(project.code(vec![line(&format!("{longest} "))]), 2);
    let value = "x".repeat(65536 - "cc a.cpp -DV= ".len());
    let long = |more: &str| but(row("a.cpp", &[]), json!({"arguments": ["cc", "a.cpp", format!("-DV={value}{more}")]}));
    assert_eq!((project.code(vec![long("")]), project.code(vec![long("x")])), (0, 2));
    let system = |length: usize| row("a.cpp", &[&format!("-isystem/{}", "s".repeat(length))]);
    assert_eq!((project.code(vec![system(4095)]), project.code(vec![system(4096)])), (0, 2));
    assert_eq!(project.code(vec![but(row("a.cpp", &[]), json!({"file": "é".repeat(2049)}))]), 2);
    assert_eq!(project.code(vec![but(row("a.cpp", &[]), json!({"directory": "a".repeat(4097)}))]), 2);
}

#[test]
fn too_many_folders_or_tables_leave_no_profile() {
    let roots: Vec<String> = (0..257).map(|i| format!("d{i}")).collect();
    let files: Vec<String> = (0..257).map(|i| format!("src/{i}.cpp")).collect();
    let headers = roots.iter().map(|root| format!("{root}/h.h"));
    // The file without a row keeps one pattern from standing for all others.
    let project = Project::new(&files.iter().cloned().chain(headers).chain(["src/sibling.cpp".into()]).collect::<Vec<_>>());
    let options: Vec<String> = roots.iter().map(|root| format!("-I{root}")).collect();
    let rows: Vec<Value> = options.iter().map(|option| row(&files[0], &[option])).collect();
    let one = |rows: Vec<Value>| project.with(rows, |r| r.scopes = vec![files[0].clone()]);
    assert_eq!(one(rows[..256].to_vec()).unwrap().exit_code, 0);
    let over = one(rows.clone()).unwrap();
    assert_eq!((over.exit_code, count(&over.manual, "chain-limit"), over.profiles.len(), over.units.len()), (1, 1, 0, 0));
    assert!(one([&rows[..], &[but(row(&files[0], &[]), json!({"arguments": []}))]].concat()).is_none(), "a later row is still read");
    let all_roots: Vec<&str> = options.iter().map(String::as_str).collect();
    assert_eq!(count(&one(vec![row(&files[0], &all_roots)]).unwrap().manual, "root-limit"), 1);
    let many = project.run(rows[..255].iter().cloned().chain(files.iter().map(|file| row(file, &[]))).collect::<Vec<_>>()).unwrap();
    assert_eq!((many.exit_code, count(&many.manual, "profile-limit"), many.profiles.len()), (1, 1, 0));
}

#[test]
fn one_run_has_limits_for_all_its_files() {
    let project = Project::small();
    assert!(project.read(&[], &[]).is_none(), "no database");
    assert!(project.with(vec![row("a.cpp", &[])], |r| r.scopes = vec!["a.cpp".into(); 257]).is_none());
    let mappings = |count: usize| (0..count).map(|i| (format!("/opt/{i}"), "inc".to_owned())).collect::<Vec<_>>();
    assert!(project.with(vec![row("/opt/1/../1/a.cpp", &[])], |r| r.mappings = mappings(256)).is_some());
    assert!(project.with(vec![row("a.cpp", &[])], |r| r.mappings = mappings(257)).is_none());

    let small = project.write("z.json", vec![row("a.cpp", &[])]);
    let mut large = b"[]".to_vec();
    large.resize((32 << 20) - fs::metadata(&small).unwrap().len() as usize, b' ');
    let path = project.write("a.json", large.clone());
    assert_eq!(project.read(&[&path, &small], &[]).unwrap().exit_code, 0);
    large.push(b' ');
    project.write("a.json", large);
    assert!(project.read(&[&path, &small], &[]).is_none());

    let one = row("a.cpp", &[]).to_string();
    let full = project.write("a.json", format!("[{}{one}]", format!("{one},").repeat(99_999)));
    let proposal = project.read(&[&full], &[]).unwrap();
    assert_eq!((proposal.exit_code, proposal.units.len(), count(&proposal.audits, "duplicates")), (0, 1, 99_999));
    assert!(project.read(&[&full, &small], &[]).is_none());
}

#[test]
fn packages_have_a_limit() {
    let project = Project::small();
    for i in 0..256 {
        project.write(&format!("packages/{i}/compile_commands.json"), vec![row("a.cpp", &[])]);
    }
    let root = project.dir.join("packages");
    assert_eq!(count(&project.read(&[], &[&root]).unwrap().audits, "databases"), 256);
    assert_eq!(pins::list(&root, 256).unwrap().entries, 256);
    assert!(pins::list(&root, 255).is_err());
    project.write("packages/more/compile_commands.json", vec![row("a.cpp", &[])]);
    assert!(project.read(&[], &[&root]).is_none());
}

#[test]
fn examples_do_not_depend_on_the_order_of_the_rows() {
    let project = Project::small();
    let mut rows: Vec<Value> = (0..48).map(|i| row("a.cpp", &[&format!("-isystem/sdk/{i}")])).collect();
    let first = project.run(rows.clone()).unwrap();
    rows.reverse();
    let second = project.run(rows).unwrap();
    let mut digests: Vec<_> = (0..48).map(|i| sha256(format!("/sdk/{i}").as_bytes())[..20].to_owned()).collect();
    digests.sort();
    let smallest: Vec<_> = digests[..16].iter().map(|digest| ("host-system".to_owned(), digest.clone())).collect();
    assert_eq!((&first.examples, &second.examples), (&smallest, &smallest));
    assert_eq!(first.audits, second.audits);
    assert_eq!((count(&first.audits, "host-system"), count(&first.audits, "duplicates")), (48, 47));
}

#[test]
fn names_count_once_against_their_limit() {
    let mut names = Names::new("a.cppinc".len());
    for _ in 0..4 {
        names.keep("a.cpp").unwrap();
        names.keep("inc").unwrap();
    }
    assert!(names.keep("two").is_err());
}
