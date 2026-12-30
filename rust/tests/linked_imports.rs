#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
#![cfg(unix)]
//! An import through a linked folder never passes a rule that stops the same import without the link.

#[path = "support/repo.rs"]
mod support;

use support::{BASELINE, Repo, text};

/// A language, the ending of its files, what is forbidden to load, and the import with `?` for the folder.
const LANGUAGES: [(&str, &str, &str, &str); 9] = [
    ("jsts", "ts", "export const b = 1;\n", "export { b } from '?/i.ts';\n"),
    ("jsts", "js", "exports.b = 1;\n", "const { b } = require('?/i');\n"),
    ("python", "py", "b = 1\n", "from ?.i import b\n"),
    ("rust", "rs", "pub fn b() {}\n", "#[path = \"?/i.rs\"]\nmod i;\n"),
    ("cpp", "h", "int b();\n", "#include \"?/i.h\"\n"),
    ("hlsl", "hlsl", "float b() { return 1; }\n", "#include \"?/i.hlsl\"\n"),
    ("wgsl", "wgsl", "fn b() -> f32 { return 1.0; }\n", "#import \"?/i.wgsl\"\n"),
    ("shell", "sh", "b=1\n", ". ?/i.sh\n"),
    ("csharp", "cs", "namespace B { public class I {} }\n", "using B;\nclass N { I i; }\n"),
];

/// The exit codes before the commit, after it and in CI. `is_old` puts the link on the target.
fn answers(row: (&str, &str, &str, &str), to: &str, linked: bool, is_old: bool) -> [(i32, String); 3] {
    let (lang, ending, body, import) = row;
    let repo = Repo::new();
    let cpp = if lang == "cpp" { "[layers.cpp]\ninclude_roots = [\".\"]\n" } else { "" };
    repo.write(".goodfence/config.toml", &format!(
        "schema = 1\nmode = \"team\"\ntarget = \"main\"\nlanguages = [\"{lang}\"]\n{cpp}[[layers.forbid]]\nid = \"guard\"\nlangs = [\"{lang}\"]\nfrom = [\"src/a/*\"]\nto = [\"{to}\"]\nreason = \"Keep it out.\"\n"
    ));
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.write(&format!("src/b/i.{ending}"), body);
    let link = || std::os::unix::fs::symlink("../b", repo.root.join("src/a/lnk")).unwrap();
    repo.write("src/a/keep.txt", "");
    if is_old {
        link();
    }
    repo.commit("base");
    repo.git(&["switch", "-q", "-c", "topic"]);
    if linked && !is_old {
        link();
    }
    let folder = match (lang, linked) {
        ("python", true) => ".lnk",
        ("python", false) => "..b",
        (_, true) => "./lnk",
        (_, false) => "../b",
    };
    repo.write(&format!("src/a/n.{ending}"), &import.replace('?', folder));
    let answer = |args: &[&str]| {
        let out = repo.goodfence(&[&["check", "--target", "main"], args].concat());
        (out.status.code().unwrap(), text(&out.stdout) + &text(&out.stderr))
    };
    let live = answer(&[]);
    repo.commit("change");
    [live, answer(&[]), answer(&["--ci"])]
}

#[test]
fn a_link_hides_a_forbidden_folder_in_no_language() {
    std::thread::scope(|scope| {
        for row in LANGUAGES {
            scope.spawn(move || {
                for (linked, is_old) in [(false, false), (true, false), (true, true)] {
                    for (code, shown) in answers(row, "src/b/**", linked, is_old) {
                        // These say which file the link leads to. The others say that they cannot tell.
                        let is_known = !linked || matches!(row.0, "jsts" | "csharp" | "python");
                        let cause = if is_known { "forbidden" } else { "unresolved" };
                        let is_found = shown.contains(&format!("goodfence-layer-{cause} src/a/n.{}", row.1));
                        assert!(code == 1 && is_found, "{row:?}, linked {linked}, old {is_old}: {code} {shown}");
                    }
                }
                for (code, shown) in answers(row, "src/c/**", false, false) {
                    assert_eq!(code, 0, "{row:?}, allowed: {shown}");
                }
            });
        }
    });
}

#[test]
fn a_script_may_go_through_a_link_to_an_allowed_folder() {
    for row in &LANGUAGES[..2] {
        for (code, shown) in answers(*row, "src/c/**", true, false) {
            assert_eq!(code, 0, "{row:?}: {shown}");
        }
        for (code, shown) in answers(*row, "src/a/lnk/**", true, false) {
            assert!(code == 1 && shown.contains("goodfence-layer-forbidden src/a/n."), "{row:?}: {code} {shown}");
        }
    }
}

/// The imported file is missing everywhere, so only the link says where the import may lead.
#[test]
fn a_link_that_is_turned_to_another_empty_folder_makes_the_import_new() {
    let link = |repo: &Repo, path: &str, to: &str| {
        let _ = std::fs::remove_file(repo.root.join(path));
        std::os::unix::fs::symlink(to, repo.root.join(path)).unwrap();
    };
    for (path, to, is_new) in [("app/lnk", "../b", true), ("app/lnk", "../way", true), ("app/lnk", "./../a", false), ("way", "c", false)] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", "schema = 1\nmode = \"team\"\ntarget = \"main\"\nlanguages = [\"jsts\"]\n[[layers.forbid]]\nid = \"guard\"\nlangs = [\"jsts\"]\nfrom = [\"app/*\"]\nto = [\"a/**\", \"b/**\"]\nreason = \"Keep it out.\"\n");
        repo.write(".goodfence/baseline.toml", BASELINE);
        for folder in ["a", "b", "c"] {
            repo.write(&format!("{folder}/keep.txt"), "");
        }
        repo.write("app/n.ts", "import './lnk/made';\n");
        link(&repo, "app/lnk", "../a");
        link(&repo, "way", "b");
        repo.commit("base");
        repo.git(&["switch", "-q", "-c", "topic"]);
        link(&repo, path, to);
        repo.commit("change");
        let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
        let shown = text(&out.stdout) + &text(&out.stderr);
        assert!(out.status.code() == Some(i32::from(is_new)) && shown.contains("goodfence-layer-unresolved app/n.ts"), "{path} to {to}: {shown}");
    }
}

/// Path and text of each file.
type Files<'a> = &'a [(&'a str, &'a str)];

/// An import that a rule forbids stays forbidden in a file with a new name. Whoever moves the file learns that it is old.
#[test]
fn an_old_import_in_a_renamed_file_is_told_as_old() {
    let rule = "[[layers.forbid]]\nid = \"guard\"\nlangs = [\"python\"]\nfrom = [\"app/*\"]\nto = [\"ui/**\"]\nreason = \"Keep it out.\"\n";
    let body = "def a():\n    return 1\ndef b():\n    return 2\n";
    let with = |imports: &str| format!("{imports}{body}");
    let (one, two) = (with("import ui.b\n"), with("import ui.b\nimport ui.c\n"));
    // The files on the target, those of the change, the exit code and whether the old name is told.
    let cases: [(&str, Files, Files, i32, bool); 9] = [
        ("renamed", &[("app/c.py", &one)], &[("app/d.py", &one)], 1, true),
        ("renamed and edited", &[("app/c.py", &one)], &[("app/d.py", &(one.clone() + "Z = 1\n"))], 1, true),
        ("copied", &[("app/c.py", &one)], &[("app/c.py", &one), ("app/d.py", &one)], 1, false),
        ("another file goes", &[("app/c.py", &one)], &[("app/d.py", "import ui.b\nX = 1\nY = 2\nZ = 3\n")], 1, false),
        ("one more import", &[("app/c.py", &one)], &[("app/d.py", &two)], 1, false),
        ("the import is new", &[("app/c.py", body)], &[("app/d.py", &one)], 1, false),
        ("one of two", &[("app/c.py", &one), ("app/e.py", &one)], &[("app/d.py", &one)], 1, false),
        ("edited", &[("app/c.py", &one)], &[("app/c.py", &(one.clone() + "Z = 1\n"))], 0, false),
        ("nothing forbidden", &[("app/c.py", body)], &[("app/d.py", body)], 0, false),
    ];
    for (name, before, after, code, is_old) in cases {
        for version in [1, 2] {
            let repo = Repo::new();
            let head = if version == 1 { "schema = 1\nmode = \"team\"\ntarget = \"main\"\nlanguages = [\"python\"]\n" } else { "schema = 2\nlanguages = [\"python\"]\n" };
            repo.write(".goodfence/config.toml", &format!("{head}{rule}"));
            if version == 1 {
                repo.write(".goodfence/baseline.toml", BASELINE);
            }
            for file in ["ui/b.py", "ui/c.py"] {
                repo.write(file, "");
            }
            before.iter().for_each(|(path, text)| repo.write(path, text));
            repo.commit("base");
            repo.git(&["switch", "-q", "-c", "topic"]);
            before.iter().for_each(|(path, _)| std::fs::remove_file(repo.root.join(path)).unwrap());
            after.iter().for_each(|(path, text)| repo.write(path, text));
            repo.commit("change");
            let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
            let shown = text(&out.stdout) + &text(&out.stderr);
            // Version 1 knows a renamed file only by equal content.
            let is_named = shown.contains("in a file that only got a new name: app/c.py is app/d.py now. A renamed file counts as new. ");
            let expected = is_old && (version == 2 || name == "renamed");
            assert!(out.status.code() == Some(code) && is_named == expected, "{name}, version {version}: {shown}");
            assert_eq!(shown.contains("a new name"), expected, "{name}, version {version}: {shown}");
        }
    }
}

/// Where a check starts: the language, the file that the rule is for, and the files that every project has.
type Project<'a> = (&'a str, &'a str, Files<'a>);

const RUST: Project = ("rust", "src/c.rs", &[
    ("Cargo.toml", "[package]\nname = \"t\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    ("src/lib.rs", "pub mod sec;\npub mod c;\npub mod e;\nmod p;\n"),
    ("src/sec.rs", "pub struct Q;\n"),
    ("src/c.rs", "pub fn a() {}\n"),
    ("src/e.rs", ""),
]);

/// Whether a check of a project stops and what it says, with these files and links on the target and these files in the
/// change. The rule keeps the file from what `to` names; without a name there is no rule. A file `->` of the change is a link.
fn answer((lang, from, project): Project, version: u8, to: &str, files: Files, links: Files, change: Files) -> (Option<i32>, String) {
    let repo = Repo::new();
    let head = if version == 1 { "schema = 1\nmode = \"team\"\ntarget = \"main\"\n" } else { "schema = 2\n" };
    let rule = format!("[[layers.forbid]]\nid = \"guard\"\nlangs = [\"{lang}\"]\nfrom = [\"{from}\"]\nto = [\"{to}\"]\nreason = \"Keep it out.\"\n");
    repo.write(".goodfence/config.toml", &format!("{head}languages = [\"{lang}\"]\n{}", if to.is_empty() { "" } else { &rule }));
    if version == 1 {
        repo.write(".goodfence/baseline.toml", BASELINE);
    }
    let link = |path: &str, target: &str| {
        let place = repo.root.join(path);
        let _ = std::fs::remove_file(&place);
        std::fs::create_dir_all(place.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, place).unwrap();
    };
    project.iter().chain(files).for_each(|(path, body)| repo.write(path, body));
    links.iter().for_each(|(path, target)| link(path, target));
    repo.commit("base");
    repo.git(&["switch", "-q", "-c", "topic"]);
    for (path, body) in change {
        match body.strip_prefix("-> ") {
            Some(target) => link(path, target),
            None => repo.write(path, body),
        }
    }
    repo.commit("change");
    let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
    (out.status.code(), text(&out.stdout) + &text(&out.stderr))
}

/// A case: its name, what the rule forbids, the files and links of the target, the change, and whether it stops.
type Case<'a> = (&'a str, &'a str, Files<'a>, Files<'a>, Files<'a>, bool);

/// Asks each case in both versions. One that stops names the import and the link.
fn judge(project: Project, cases: &[Case]) {
    let wrong = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for part in cases.chunks(cases.len().div_ceil(6)) {
            let wrong = &wrong;
            scope.spawn(move || {
                for (name, to, files, links, change, stops) in part {
                    for version in [1, 2] {
                        let (code, shown) = answer(project, version, to, files, links, change);
                        let is_named = ["unresolved", "forbidden"].iter().any(|kind| shown.contains(&format!("HARD FAIL goodfence-layer-{kind} {}:", project.1))) && shown.contains("behind a link, and goodfence follows none");
                        if code != Some(i32::from(*stops)) || is_named != *stops {
                            wrong.lock().unwrap().push(format!("{name}, version {version}: {code:?} {shown}"));
                        }
                    }
                }
            });
        }
    });
    let wrong = wrong.into_inner().unwrap();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Nobody reads a source behind a link, so a new import of it stops for each rule. A link to a folder counts only where a
/// rule names files that could be in it, or the file that the import spells through it. What is old only warns, and so does what the same import without a link may do.
#[test]
fn a_new_rust_import_through_a_link_of_the_target_stops() {
    const NEW: Files = &[("src/c.rs", "use crate::p::Q;\npub fn a() {}\n")];
    const BELOW: Files = &[("src/c.rs", "use crate::p::sec::Q;\n")];
    const PICKED: Files = &[("src/c.rs", "use crate::x::Q;\n")];
    const HELPER: Files = &[("src/c.rs", "use crate::p::helper;\n")];
    let (link, far) = ([("src/p.rs", "../far.txt")], [("far.txt", "pub struct Q;\npub struct R;\n")]);
    let old = [far[0], NEW[0]];
    let (in_folder, folder) = ([("far/mod.rs", "pub mod sec;\npub struct Q;\n"), ("far/sec.rs", "pub struct Q;\n")], [("src/p", "../far")]);
    let unmounted = [("far/mod.rs", "pub fn helper() {}\n"), ("far/helper.rs", "pub struct Z;\n")];
    judge(RUST, &[
        ("the link is the forbidden file", "src/p.rs", &far, &link, NEW, true),
        ("the file at its end is", "far.txt", &far, &link, NEW, true),
        ("the forbidden file is a module of it", "src/p/sec.rs", &[("far.txt", "pub mod sec;\n"), ("src/p/sec.rs", "pub struct Q;\n")], &link, BELOW, true),
        ("a module of it has its place in an attribute", "src/sec.rs", &[("far.txt", "#[path = \"sec.rs\"]\npub mod x;\n")], &link, &[("src/c.rs", "use crate::p::x::Q;\n")], true),
        ("the link is a folder", "src/p/mod.rs", &in_folder, &folder, NEW, true),
        ("the folder at its end", "far/*", &in_folder, &folder, NEW, true),
        ("a module in the folder", "src/p/sec.rs", &in_folder, &folder, BELOW, true),
        ("a module in the folder at its end", "far/sec.rs", &in_folder, &folder, BELOW, true),
        ("only the module around it, at its end", "far/mod.rs", &in_folder, &folder, BELOW, false),
        ("the folder is turned to a forbidden one", "sec/*", &[in_folder[0], ("sec/mod.rs", "pub struct Q;\n"), NEW[0]], &folder, &[("src/p", "-> ../sec")], true),
        ("an old import through the folder", "far/*", &[in_folder[0], NEW[0]], &folder, &[("src/e.rs", "pub fn b() {}\n")], false),
        ("a file of the folder that no module declares", "far/mod.rs", &unmounted, &folder, HELPER, true),
        ("a file of the folder that no module declares, at its end", "far/helper.rs", &unmounted, &folder, HELPER, false),
        ("a module that the folder declares, at its end", "far/helper.rs", &[("far/mod.rs", "pub mod helper;\n"), unmounted[1]], &folder, HELPER, true),
        ("out of the repository", "src/sec.rs", &[], &[("src/p.rs", "/etc/p.rs")], NEW, true),
        ("a second import beside an old one", "far.txt", &old, &link, &[("src/c.rs", "use crate::p::Q;\nuse crate::p::R;\n")], true),
        ("the link is turned to the forbidden file", "src/sec.rs", &old, &link, &[("src/p.rs", "-> sec.rs")], true),
        ("another file is forbidden", "src/sec.rs", &far, &link, NEW, true),
        ("another file than that in the folder", "src/sec.rs", &in_folder, &folder, NEW, false),
        ("another module of the folder", "src/p/sec.rs", &in_folder, &folder, NEW, true),
        ("it passes on what an ordinary file may pass on", "src/sec.rs", &[("far.txt", "pub use crate::sec::Q;\n")], &link, NEW, true),
        ("an ordinary file passes it on", "src/sec.rs", &[("src/p.rs", "pub use crate::sec::Q;\n")], &[], NEW, false),
        ("an old import moves", "far.txt", &old, &link, &[("src/c.rs", "pub fn b() {}\nuse crate::p::Q;\n")], false),
        ("another file changes", "far.txt", &old, &link, &[("src/e.rs", "pub fn b() {}\n")], false),
        ("nobody imports it anew", "far.txt", &far, &link, &[("src/c.rs", "pub fn b() {}\n")], false),
        ("no rule holds for the file", "far.txt", &far, &link, &[("src/e.rs", "use crate::p::Q;\n")], false),
        ("no rule at all", "", &far, &link, NEW, false),
        ("an import that meets no link", "far.txt", &far, &link, &[("src/c.rs", "use crate::e::Q;\n")], false),
        ("an ordinary file", "src/sec.rs", &[("src/p.rs", "pub struct Q;\n")], &[], NEW, false),
        ("the link of a folder beside the file", "far/*", &[("src/p.rs", "pub struct Q;\n"), in_folder[0]], &folder, NEW, false),
        ("Git ignores the file", "src/p.rs", &[(".gitignore", "src/p.rs\n"), ("src/p.rs", "pub struct Q;\n")], &[], NEW, false),
        ("Git ignores what the link leads to", "far.txt", &[(".gitignore", "far.txt\n"), far[0]], &link, NEW, true),
        ("some targets take the link", "far.txt", &[far[0], ("src/lib.rs", "pub mod c;\npub mod e;\n#[cfg_attr(unix, path = \"p.rs\")]\nmod x;\n"), ("src/x.rs", "pub struct Q;\n")], &link, PICKED, true),
        ("some targets take a file in the linked folder", "src/p/*", &[in_folder[0], ("src/lib.rs", "pub mod c;\npub mod e;\n#[cfg_attr(unix, path = \"p/mod.rs\")]\nmod x;\n"), ("src/x.rs", "pub struct Q;\n")], &folder, PICKED, true),
        ("the other targets take the link", "far.txt", &[far[0], ("src/lib.rs", "pub mod c;\npub mod e;\n#[cfg_attr(windows, path = \"x.rs\")]\nmod p;\n"), ("src/x.rs", "pub struct Q;\n")], &link, NEW, true),
        ("no target takes the link", "far.txt", &[far[0], ("src/lib.rs", "pub mod c;\npub mod e;\n#[cfg_attr(unix, path = \"y.rs\")]\nmod x;\n"), ("src/x.rs", "pub struct Q;\n"), ("src/y.rs", "pub struct Q;\n")], &link, PICKED, false),
        ("a module below one that some targets take from the link", "far.txt", &[far[0], ("src/lib.rs", "pub mod c;\n#[cfg_attr(unix, path = \"p.rs\")]\nmod x;\n"), ("src/x.rs", "pub mod sec;\n"), ("src/x/sec.rs", "pub struct Q;\n")], &link, &[("src/c.rs", "use crate::x::sec::Q;\n")], true),
        ("from inside the module that some targets take from the link", "far.txt", &[far[0], ("src/lib.rs", "#[cfg_attr(unix, path = \"p.rs\")]\nmod x;\n"), ("src/x.rs", "#[path = \"c.rs\"]\nmod c;\npub struct Q;\n")], &link, &[("src/c.rs", "use super::Q;\n")], false),
        ("a line for a module that the other targets take from the link", "far.txt", &[far[0], ("src/x.rs", "")], &[("src/c/p.rs", "../../far.txt")], &[("src/c.rs", "#[cfg_attr(windows, path = \"x.rs\")]\nmod p;\n")], true),
        ("a line for a module that no target takes from the link", "far.txt", &[far[0], ("src/x.rs", ""), ("src/c/y.rs", "")], &[("src/c/p.rs", "../../far.txt")], &[("src/c.rs", "#[cfg_attr(windows, path = \"x.rs\")]\nmod y;\n")], false),
        ("a path attribute crosses a link before going up", "src/c/door/**", &[("src/c/pick.rs", "pub struct X;\n"), ("far/pick.rs", "pub struct Q;\n"), ("far/sub/keep.rs", "")], &[("src/c/door", "../../far/sub")], &[("src/c.rs", "#[path = \"c/door/../pick.rs\"]\nmod x;\n")], true),
        ("a path attribute crosses a non-judged link before going up", "other/**", &[("src/c/pick.rs", "pub struct X;\n"), ("far/pick.rs", "pub struct Q;\n"), ("far/sub/keep.rs", "")], &[("src/c/door", "../../far/sub")], &[("src/c.rs", "#[path = \"c/door/../pick.rs\"]\nmod x;\n")], false),
        ("a path attribute crosses a plain folder before going up", "src/c/door/**", &[("src/c/pick.rs", "pub struct X;\n"), ("src/c/door/keep.rs", "")], &[], &[("src/c.rs", "#[path = \"c/door/../pick.rs\"]\nmod x;\n")], false),
        ("a conditional path attribute crosses a link before going up", "src/c/door/**", &[("src/c/pick.rs", "pub struct X;\n"), ("src/c/x.rs", "pub struct Y;\n"), ("far/pick.rs", "pub struct Q;\n"), ("far/sub/keep.rs", "")], &[("src/c/door", "../../far/sub")], &[("src/c.rs", "#[cfg_attr(unix, path = \"c/door/../pick.rs\")]\nmod x;\n")], true),
        ("a conditional path attribute crosses a non-judged link before going up", "other/**", &[("src/c/pick.rs", "pub struct X;\n"), ("src/c/x.rs", "pub struct Y;\n"), ("far/pick.rs", "pub struct Q;\n"), ("far/sub/keep.rs", "")], &[("src/c/door", "../../far/sub")], &[("src/c.rs", "#[cfg_attr(unix, path = \"c/door/../pick.rs\")]\nmod x;\n")], false),
        ("a use of a module whose path attribute crosses a link before going up", "src/door/**", &[("src/lib.rs", "pub mod c;\n#[path = \"door/../pick.rs\"]\nmod x;\n"), ("src/pick.rs", "pub struct X;\n"), ("far/pick.rs", "pub struct Q;\n"), ("far/sub/keep.rs", "")], &[("src/door", "../far/sub")], PICKED, true),
        ("a path attribute goes up through a link to a file that it does not mean", "src/pick.rs", &[("src/lib.rs", "pub mod c;\n#[path = \"door/../pick.rs\"]\nmod x;\n"), ("src/pick.rs", "pub struct X;\n"), ("far/pick.rs", "pub struct Q;\n"), ("far/sub/keep.rs", "")], &[("src/door", "../far/sub")], PICKED, false),
        ("a path attribute goes up through a link to the file at its end", "far/pick.rs", &[("src/lib.rs", "pub mod c;\n#[path = \"door/../pick.rs\"]\nmod x;\n"), ("src/pick.rs", "pub struct X;\n"), ("far/pick.rs", "pub struct Q;\n"), ("far/sub/keep.rs", "")], &[("src/door", "../far/sub")], PICKED, true),
    ]);
    // A path attribute that goes up again after a link to a folder beside it names the same file as without the link.
    let attr = [("src/lib.rs", "pub mod c;\n#[cfg_attr(unix, path = \"door/../pick.rs\")]\nmod x;\n"), ("src/x.rs", "pub struct Q;\n"), ("src/pick.rs", "pub struct Q;\n"), ("src/s/keep.rs", "")];
    let plain = [attr[0], attr[1], attr[2], ("src/door/keep.rs", "")];
    let door = [("src/door", "s")];
    for (to, files, links, stops) in [("src/pick.rs", &attr[..], &door[..], true), ("src/pick.rs", &plain, &[], true), ("other/**", &attr, &door, false)] {
        for version in [1, 2] {
            let (code, shown) = answer(RUST, version, to, files, links, PICKED);
            let is_named = shown.contains("HARD FAIL goodfence-layer-") && shown.contains("path 'src/pick.rs'");
            assert!(code == Some(i32::from(stops)) && is_named == stops, "{to}, version {version}, {links:?}: {code:?} {shown}");
        }
    }
    // The library of the package is the link, and a program of the package uses it.
    let files = [("far.txt", "pub struct Q;\n"), ("src/main.rs", "mod c;\nfn main() {}\n"), ("Cargo.toml", "[package]\nname = \"t\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\npath = \"src/lib2.rs\"\n")];
    for (to, change, stops) in [("far.txt", "use t::Q;\n", true), ("src/lib2.rs", "use t::Q;\n", true), ("src/sec.rs", "use t::sec::Q;\n", true), ("src/sec.rs", "use t::Q;\n", true)] {
        let (code, shown) = answer(RUST, 2, to, &files, &[("src/lib2.rs", "../far.txt")], &[("src/c.rs", change)]);
        assert!(code == Some(i32::from(stops)) && shown.contains("behind a link, and goodfence follows none") == stops, "{to}: {code:?} {shown}");
    }
}

#[test]
fn a_new_python_import_through_a_link_of_the_target_stops() {
    const PYTHON: Project = ("python", "src/c.py", &[("src/c.py", "A = 1\n"), ("src/e.py", ""), ("sec/q.py", "Q = 1\n")]);
    const NEW: Files = &[("src/c.py", "from src.p import Q\n")];
    const BELOW: Files = &[("src/c.py", "from src.p.i import Q\n")];
    let (link, far) = ([("src/p.py", "../far/p.py")], [("far/p.py", "Q = 1\nR = 1\n")]);
    let package = [far[0], ("src/__init__.py", "")];
    let old = [far[0], NEW[0]];
    let (folder, in_folder) = ([("src/p", "../far")], [("far/i.py", "Q = 1\n")]);
    // Only a module file loses its extension in an import. A folder keeps every dot of its name.
    let doors = [("far/__init__.py", ""), ("far/q.py", "Q = 1\n"), ("door/__init__.py", ""), ("door/q.py", "Q = 2\n")];
    judge(PYTHON, &[
        ("the link is the forbidden file", "src/p.py", &far, &link, NEW, true),
        ("the file at its end is", "far/p.py", &far, &link, NEW, true),
        ("in a package", "far/p.py", &package, &link, NEW, true),
        ("in a package by its own name", "far/p.py", &[far[0], ("lib/pkg/__init__.py", "")], &[("lib/pkg/p.py", "../../far/p.py")], &[("src/c.py", "import pkg.p\n")], true),
        ("a plain import", "src/p.py", &far, &link, &[("src/c.py", "import src.p\n")], true),
        ("a module of a folder", "src/p.py", &far, &link, &[("src/c.py", "from src import p\n")], true),
        ("a relative import", "far/p.py", &far, &link, &[("src/c.py", "from .p import Q\n")], true),
        ("a relative module", "far/p.py", &far, &link, &[("src/c.py", "from . import p\n")], true),
        ("a file beside it", "far/p.py", &far, &link, &[("src/c.py", "import p\n")], true),
        ("the link is a folder", "src/p/**", &in_folder, &folder, BELOW, true),
        ("the folder at its end", "far/**", &in_folder, &folder, BELOW, true),
        ("a module of the linked folder", "far/**", &in_folder, &folder, &[("src/c.py", "from src.p import i\n")], true),
        ("the folder is a package", "far/**", &[("far/__init__.py", "Q = 1\n")], &folder, NEW, true),
        ("a package by its own name", "far/**", &[("far/__init__.py", ""), in_folder[0]], &[("lib/pkg", "../far")], &[("src/c.py", "import pkg.i\n")], true),
        ("another module of the folder", "far/x.py", &[in_folder[0], ("far/x.py", "")], &folder, BELOW, false),
        ("no such file at its end", "far/**", &in_folder, &folder, &[("src/c.py", "import src.p.gone\n")], false),
        ("the folder is turned to a forbidden one", "sec/**", &[in_folder[0], ("sec/i.py", ""), BELOW[0]], &folder, &[("src/p", "-> ../sec")], true),
        ("an old import through the folder", "far/**", &[in_folder[0], BELOW[0]], &folder, &[("src/e.py", "B = 1\n")], false),
        ("a link to a link", "far/p.py", &far, &[link[0], ("src/way.py", "p.py")], &[("src/c.py", "import src.way\n")], true),
        ("out of the repository", "sec/**", &[], &[("src/p.py", "/etc/p.py")], NEW, true),
        ("a second import beside an old one", "far/p.py", &old, &link, &[("src/c.py", "from src.p import Q\nimport src.p\nimport p\n")], true),
        ("the link is turned to the forbidden file", "sec/**", &old, &link, &[("src/p.py", "-> ../sec/q.py")], true),
        ("another file is forbidden", "sec/**", &far, &link, NEW, true),
        ("another file, relative", "sec/**", &far, &link, &[("src/c.py", "from .p import Q\n")], true),
        ("another file, in a package", "sec/**", &package, &link, NEW, true),
        ("an old import moves", "far/p.py", &old, &link, &[("src/c.py", "B = 1\nfrom src.p import Q\n")], false),
        ("another file changes", "far/p.py", &old, &link, &[("src/e.py", "B = 1\n")], false),
        ("nobody imports it anew", "far/p.py", &far, &link, &[("src/c.py", "import os\nimport numpy.linalg\n")], false),
        ("no rule holds for the file", "far/p.py", &far, &link, &[("src/e.py", "from src.p import Q\n")], false),
        ("no rule at all", "", &far, &link, NEW, false),
        ("a new link without an import", "far/p.py", &far, &[("src/x.py", "e.py")], &[("src/c.py", "import src.e\n")], false),
        ("a tree of links to a library", "sec/**", &[], &[("vendor/numpy", "/nix/store/numpy")], &[("src/c.py", "import numpy\n")], false),
        ("Git ignores what the link leads to", "far/p.py", &[(".gitignore", "far\n"), far[0]], &link, NEW, true),
        ("the links go round", "far/p.py", &far, &[("src/p.py", "p.py")], NEW, true),
        ("a module by a list of names", "far/p.py", &package, &link, &[("src/c.py", "p = __import__('src', fromlist=['p'])\n")], true),
        ("a folder by a list of names", "src/p/**", &[("src/__init__.py", ""), ("far/__init__.py", "")], &folder, &[("src/c.py", "p = __import__('src', None, None, ('e', 'p'))\n")], true),
        ("a list without the link", "far/p.py", &package, &link, &[("src/c.py", "e = __import__('src', fromlist=['e', 'A'])\n")], false),
        ("a folder in a package under a dotted parent directory", "lib.v1/outer/door/**", &[("lib.v1/outer/__init__.py", ""), ("far/__init__.py", "Q = 1\n")], &[("lib.v1/outer/door", "../../far")], &[("src/c.py", "d = __import__('outer', fromlist=['door'])\n")], true),
        ("a non-judged folder in a package under a dotted parent directory", "other/**", &[("lib.v1/outer/__init__.py", ""), ("far/__init__.py", "Q = 1\n")], &[("lib.v1/outer/door", "../../far")], &[("src/c.py", "d = __import__('outer', fromlist=['door'])\n")], false),
        ("a plain module beside a linked folder under a dotted parent directory", "lib.v1/outer/door/**", &[("lib.v1/outer/__init__.py", ""), ("lib.v1/outer/ok.py", "K = 1\n"), ("far/__init__.py", "Q = 1\n")], &[("lib.v1/outer/door", "../../far")], &[("src/c.py", "o = __import__('outer', fromlist=['ok'])\n")], false),
        ("a linked package by its own name, even with another owner", "lib/door/**", &[("far/__init__.py", ""), ("far/q.py", "Q = 1\n"), ("door/q.py", "Q = 2\n")], &[("lib/door", "../far")], &[("src/c.py", "import door.q\n")], true),
        ("a non-judged linked package by its own name", "other/**", &[("far/__init__.py", ""), ("far/q.py", "Q = 1\n"), ("door/q.py", "Q = 2\n")], &[("lib/door", "../far")], &[("src/c.py", "import door.q\n")], false),
        ("a linked folder without __init__.py by its own name", "lib/door/**", &[("far/q.py", "Q = 1\n"), ("door/q.py", "Q = 2\n")], &[("lib/door", "../far")], &[("src/c.py", "import door.q\n")], false),
        ("a linked package with a dot in its name", "lib/door.v1/**", &doors, &[("lib/door.v1", "../far")], &[("src/c.py", "import door.q\n")], false),
        ("a linked package that ends like a stub", "lib/door.pyi/**", &doors, &[("lib/door.pyi", "../far")], &[("src/c.py", "import door.q\n")], false),
        ("a linked package that ends like a Rust file", "lib/door.rs/**", &doors, &[("lib/door.rs", "../far")], &[("src/c.py", "import door.q\n")], false),
        ("a linked package without a dot", "lib/door/**", &doors, &[("lib/door", "../far")], &[("src/c.py", "import door.q\n")], true),
    ]);
}

/// The names of a script say nothing about its place. So a link counts where the file at its end is a script as well, and
/// a line that nothing explains stops where a rule names a link that nobody reads.
#[test]
fn a_new_csharp_reference_to_a_file_behind_a_link_of_the_target_stops() {
    const CSHARP: Project = ("csharp", "src/C.cs", &[("src/C.cs", "class C { void M() {} }\n"), ("src/E.cs", "class E {}\n"), ("other/O.cs", "namespace O { public class R {} }\n")]);
    const P: &str = "namespace P { public class Q { public static void F() {} } }\n";
    const FORMS: [&str; 4] = ["using P;\nclass C { void M() { Q.F(); } }\n", "using static P.Q;\nclass C { void M() { F(); } }\n", "class C { void M() { global::P.Q.F(); } }\n", "class C { void M() { P.Q.F(); } }\n"];
    let (script, link) = ([("far/P.cs", P)], [("src/P.cs", "../far/P.cs")]);
    let (hidden, blind) = ([("far/P.txt", P)], [("src/P.cs", "../far/P.txt")]);
    let folder = [("src/lib", "../far")];
    let check = |name: &str, to: &str, files: Files, links: Files, body: &str, shown: Option<&str>| {
        for version in [1, 2] {
            let (code, text) = answer(CSHARP, version, to, files, links, &[("src/C.cs", body)]);
            let is_told = shown.is_none_or(|part| text.contains("HARD FAIL goodfence-layer-") && text.contains(part));
            assert!(code == Some(i32::from(shown.is_some())) && is_told, "{name}, version {version}, {body}: {code:?} {text}");
        }
    };
    for form in FORMS {
        check("the link is the forbidden file", "src/P.cs", &script, &link, form, Some("path 'src/P.cs'"));
        check("a folder with a link", "src/lib/**", &script, &folder, form, Some("path 'src/lib/P.cs'"));
        let told = Some("nobody reads 'src/P.cs', which could declare it");
        check("only the link is a script", "src/P.cs", &hidden, &blind, form, told);
        check("the file at the end of the only script", "far/P.txt", &hidden, &blind, form, told);
        check("another file is forbidden", "other/**", &script, &link, form, Some("behind a link, and goodfence follows none: src/P.cs -> ../far/P.cs"));
        check("another file is forbidden, only the link is a script", "other/**", &hidden, &blind, form, told);
        check("a folder that no rule names", "other/**", &script, &folder, form, None);
        check("no rule at all", "", &hidden, &blind, form, None);
    }
    let project = ("C.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.1\" /></ItemGroup></Project>\n");
    for body in ["using System.Linq;\nclass C {}\n", "using Newtonsoft.Json;\nclass C {}\n", "using O;\nclass C { R r; }\n"] {
        check("a library or an allowed file", "src/P.cs", &[script[0], project], &link, body, None);
        check("a library or an allowed file, the link is elsewhere", "other/N.cs", &[hidden[0], project], &blind, body, None);
    }
    let page = [("README.md", "# A page\n")];
    check("the link leads to a file that is no script", "**/docs/**", &page, &[("src/README.md", "../README.md")], "using Some.Library;\nclass C {}\n", None);
    check("the link leads nowhere", "**/docs/**", &page, &[("src/README.md", "../GONE.md")], "using Some.Library;\nclass C {}\n", Some("nobody reads 'src/README.md', which could declare it"));
    check("a name that nothing explains, but the script is known", "src/P.cs", &script, &link, "using Some.Library;\nclass C {}\n", None);
    // `P.Q` can be a type of a library that the file opens, and `global::` rules that out.
    let implicit = ("C.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>\n");
    let opens = ("src/C.cs", "using System.Linq;\nclass C {}\n");
    check("a name of an opened library", "src/P.cs", &[hidden[0], opens], &blind, &format!("using System.Linq;\n{}", FORMS[3]), None);
    check("a name of a library that the project opens", "src/P.cs", &[hidden[0], implicit], &blind, FORMS[3], None);
    check("a whole name beside a library", "src/P.cs", &[hidden[0], opens], &blind, &format!("using System.Linq;\n{}", FORMS[2]), Some("nobody reads 'src/P.cs', which could declare it"));
    // Both stand in the folder, so no link is on the way from one to the other.
    for (to, code) in [("src/lib/**", 0), ("far/**", 1)] {
        let inside = ("csharp", "far/C.cs", &[("far/C.cs", "class C {}\n"), script[0]][..]);
        let (found, shown) = answer(inside, 2, to, &[], &folder, &[("far/C.cs", FORMS[0])]);
        assert!(found == Some(code), "{to}: {found:?} {shown}");
    }
    let old = [script[0], ("src/C.cs", FORMS[3])];
    let (code, shown) = answer(CSHARP, 2, "src/P.cs", &old, &link, &[("src/C.cs", "class C { int i; void M() { P.Q.F(); } }\n")]);
    assert_eq!(code, Some(0), "{shown}");
    // Many unrelated links to the same folder never crowd out a judged link.
    let decoys: Vec<String> = (0..64).map(|i| format!("a{i:02}")).collect();
    let mut many: Vec<(&str, &str)> = decoys.iter().map(|name| (name.as_str(), "far")).collect();
    many.push(("src/lib", "../far"));
    check("a judged link behind 64 unrelated links", "src/lib/**", &script, &many, FORMS[0], Some("path 'src/lib/P.cs'"));
    check("65 unrelated links with another rule", "other/**", &script, &many, FORMS[0], None);
    // Links that only a rule of another script judges never stop this one by their number, nor crowd out its own link.
    const TWO_RULES: &str = "schema = 2\nlanguages = [\"csharp\"]\n[[layers.forbid]]\nid = \"guard\"\nlangs = [\"csharp\"]\nfrom = [\"src/C.cs\"]\nto = [\"src/lib/**\"]\nreason = \"Keep it out.\"\n[[layers.forbid]]\nid = \"other\"\nlangs = [\"csharp\"]\nfrom = [\"other/R.cs\"]\nto = [\"a*/**\"]\nreason = \"Keep it out.\"\n";
    let names: Vec<String> = (0..65).map(|i| format!("a{i:02}")).collect();
    let crowd = |own: &'static str, count: usize| -> Vec<(&str, &str)> { names[..count].iter().map(|name| (name.as_str(), "far")).chain([("src/lib", own)]).collect() };
    for (name, links, code) in [("65 links of another rule", crowd("../other", 65), 0), ("64 links of another rule", crowd("../other", 64), 0), ("65 links of another rule beside its own", crowd("../far", 65), 1)] {
        let (found, shown) = answer(CSHARP, 2, "src/lib/**", &[script[0], (".goodfence/config.toml", TWO_RULES)], &links, &[("src/C.cs", FORMS[0])]);
        assert!(found == Some(code) && shown.contains("path 'src/lib/P.cs'") == (code == 1), "{name}: {found:?} {shown}");
    }
    // More than 64 judged links to one folder still stop instead of dropping the 65th.
    let judged_decoys: Vec<String> = (0..64).map(|i| format!("src/lib/a{i:02}")).collect();
    let mut many_judged: Vec<(&str, &str)> = judged_decoys.iter().map(|name| (name.as_str(), "../../far")).collect();
    many_judged.push(("src/lib/z", "../../far"));
    check("more than 64 judged links to one folder", "src/lib/z/**", &script, &many_judged, FORMS[0], Some("path 'src/lib/z/P.cs'"));
    check("more than 64 judged links matching one rule", "src/lib/**", &script, &many_judged, FORMS[0], Some("behind a link, and goodfence follows none"));
}

/// What nobody reads could declare a name that looks like one of a library. So a line for a library stops where a link
/// stands in what a rule forbids. One that was there is not told again, however many there are: the link is told once.
#[test]
fn a_new_line_for_a_library_stops_while_a_link_of_the_target_could_declare_its_name() {
    const CSHARP: Project = ("csharp", "src/C.cs", &[("src/C.cs", "using System;\nusing System.IO;\nclass C {}\n"), ("other/O.cs", "namespace O { public class R {} }\n")]);
    let far = ("far/P.txt", "namespace System.Secret { public class Q {} }\n");
    let project = ("C.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.1\" /></ItemGroup></Project>\n");
    let files = [far, project];
    let script = [("src/P.cs", "../far/P.txt")];
    let folder = [("src/lib", "../../ext")];
    let old = CSHARP.2[0].1;
    let hard = |text: &str| text.lines().filter(|line| line.starts_with("HARD FAIL")).map(str::to_owned).collect::<Vec<_>>();
    for version in [1, 2] {
        let (code, shown) = answer(CSHARP, version, "src/P.cs", &files, &script, &[("src/C.cs", "using UnknownVendor.Magic;\nclass C {}\n")]);
        assert_eq!(code, Some(1), "{shown}");
        assert!(shown.contains("goodfence-layer-unresolved src/C.cs:1") && !shown.contains("goodfence-csharp-using-unexplained"), "{shown}");
        for line in ["using System.Secret;", "using System.Linq;", "using Newtonsoft.Json.Secret;", "using static System.Secret.Q;", "using Q = System.Secret.Q;", "global using System.Secret;"] {
            let body = format!("{line}\n{old}");
            for (to, links, link) in [("src/P.cs", &script, "src/P.cs"), ("far/**", &script, "src/P.cs"), ("src/lib/**", &folder, "src/lib"), ("src/lib/P/*.cs", &folder, "src/lib")] {
                let (code, shown) = answer(CSHARP, version, to, &files, links, &[("src/C.cs", &body)]);
                let stops = hard(&shown);
                let is_told = matches!(&*stops, [stop] if stop.contains("goodfence-layer-unresolved src/C.cs:1") && [&format!("the link '{link}'"), "rule 'guard'", "remove the link"].iter().all(|part| shown.contains(*part)));
                assert!(code == Some(1) && is_told, "version {version}, {to}, {line}: {code:?} {shown}");
            }
            for links in [&script, &folder] {
                let (code, shown) = answer(CSHARP, version, "other/N.cs", &files, links, &[("src/C.cs", &body)]);
                assert!(code == Some(0) && !shown.contains("goodfence-layer-"), "version {version}, a link elsewhere, {line}: {code:?} {shown}");
            }
        }
        // The second one opens the name in another place, and one that only moves is the old one.
        let first = "namespace A { using System.Secret; class A1 {} }\n";
        for (now, stops) in [(first.to_owned() + &first.replace('A', "B"), true), (format!("class Z {{}}\n{first}"), false)] {
            let (code, shown) = answer(CSHARP, version, "src/P.cs", &[far, ("src/C.cs", first)], &script, &[("src/C.cs", &now)]);
            assert!(code == Some(i32::from(stops)) && shown.contains("goodfence-layer-unresolved") == stops, "version {version}, {now}: {code:?} {shown}");
        }
        let body = format!("{old}class D {{}}\n");
        let (code, shown) = answer(CSHARP, version, "src/P.cs", &files, &script, &[("src/C.cs", &body)]);
        let told = shown.lines().filter(|line| line.contains("WARN goodfence-entry-unreadable src/P.cs")).count();
        assert!(code == Some(0) && told == 1 && !shown.contains("goodfence-layer-unresolved"), "version {version}, old lines: {code:?} {shown}");
        let (code, shown) = answer(CSHARP, version, "src/P.cs", &files, &[], &[("src/C.cs", &body), ("src/P.cs", "-> ../far/P.txt")]);
        assert!(code == Some(1) && !shown.contains("goodfence-layer-unresolved"), "version {version}, a new link and old lines: {code:?} {shown}");
    }
}

/// Deleting or loosening permissions on a forbidden directory behind a symlink must not hide
/// either the unsafe directory finding or the forbidden import through the link.
#[test]
fn deleting_or_loosening_symlinked_forbidden_target_dir_still_blocks() {
    use std::os::unix::fs::PermissionsExt;
    let set_mode = |path: &std::path::Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let setup_python = || {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", concat!(
            "schema = 2\nlanguages = [\"python\"]\n",
            "[[layers.forbid]]\nid = \"guard\"\nlangs = [\"python\"]\n",
            "from = [\"src/**\"]\nto = [\"far/**\"]\nreason = \"Keep far out.\"\n",
        ));
        repo.write("src/c.py", "A = 1\n");
        repo.write("far/__init__.py", "");
        repo.write("far/i.py", "Q = 1\n");
        std::fs::create_dir_all(repo.root.join("lib")).unwrap();
        std::os::unix::fs::symlink("../far", repo.root.join("lib/pkg")).unwrap();
        repo.commit("base");
        repo.git(&["switch", "-q", "-c", "topic"]);
        repo.write("src/c.py", "import pkg.i\n");
        repo
    };
    // 1. Live `chmod 777 far && rm far/*` keeps both the unsafe-dir finding and the forbidden import.
    {
        let repo = setup_python();
        set_mode(&repo.root.join("far"), 0o777);
        std::fs::remove_file(repo.root.join("far/__init__.py")).unwrap();
        std::fs::remove_file(repo.root.join("far/i.py")).unwrap();
        let out = repo.goodfence(&["check", "--target", "main"]);
        let shown = text(&out.stdout) + &text(&out.stderr);
        set_mode(&repo.root.join("far"), 0o755);
        assert_eq!(out.status.code(), Some(1), "chmod 777 + rm far/*: {shown}");
        assert!(shown.contains("HARD FAIL goodfence-entry-unreadable far"), "missing layer_issue: {shown}");
        assert!(
            ["unresolved", "forbidden"].iter().any(|k| shown.contains(&format!("HARD FAIL goodfence-layer-{k} src/c.py:1")))
                && shown.contains("behind a link, and goodfence follows none"),
            "missing linked layer finding: {shown}"
        );
    }
    // 2. Even with normal directory mode, deleting target files behind the link still blocks in check and --ci.
    {
        let repo = setup_python();
        std::fs::remove_file(repo.root.join("far/__init__.py")).unwrap();
        std::fs::remove_file(repo.root.join("far/i.py")).unwrap();
        for args in [&["check", "--target", "main"][..], &["check", "--ci", "--target", "main"]] {
            if args.contains(&"--ci") {
                repo.commit("empty far");
            }
            let out = repo.goodfence(args);
            let shown = text(&out.stdout) + &text(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{args:?}: {shown}");
            assert!(
                ["unresolved", "forbidden"].iter().any(|k| shown.contains(&format!("HARD FAIL goodfence-layer-{k} src/c.py:1")))
                    && shown.contains("behind a link, and goodfence follows none"),
                "{args:?}: {shown}"
            );
        }
    }
    // 3. Unreadable target directory behind the link still blocks.
    {
        let repo = setup_python();
        set_mode(&repo.root.join("far"), 0o000);
        let out = repo.goodfence(&["check", "--target", "main"]);
        let shown = text(&out.stdout) + &text(&out.stderr);
        set_mode(&repo.root.join("far"), 0o755);
        assert_eq!(out.status.code(), Some(1), "chmod 000 far: {shown}");
    }
}
