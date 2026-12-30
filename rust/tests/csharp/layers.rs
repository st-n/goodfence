//! What the imports of a few files lead to, from the sources to the references that the rules are asked about.
use super::*;
use crate::{
    authority::layers::{Layers, csharp::Csharp},
    facts_types::{FileFacts, FileRole},
    resolvers::ctx::{Listing, Read},
};

struct Files(BTreeMap<String, Vec<u8>>);

impl Read for Files {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        Ok(paths.iter().map(|path| self.0.get(*path).cloned()).collect())
    }
}

/// The policy includes every file that is not called `*.g.cs`.
struct Tree {
    files: Files,
    listing: Listing,
    cfg: Layers,
    unity: Option<UnityIndex>,
}

fn rule(id: &str, to: &[&str], to_external: &[&str]) -> Rule {
    let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
    Rule {
        id: id.into(),
        langs: vec![LANG.into()],
        from: vec!["**".into()],
        from_role: None,
        to_role: None,
        except_from: vec![],
        to: owned(to),
        to_external: owned(to_external),
        dev: true,
        waivable: false,
        reason: "Boundary.".into(),
    }
}

fn tree<P: Into<String>, S: AsRef<[u8]>>(files: impl IntoIterator<Item = (P, S)>) -> Tree {
    let files: BTreeMap<String, Vec<u8>> = files.into_iter().map(|(path, src)| (path.into(), src.as_ref().to_vec())).collect();
    let externals = ["ns:System", "ns:Microsoft", "ns:UnityEngine", "ns:UnityEditor", "ns:NUnit", "ns:Vendor", "ns:Vendor.Sdk", "ns:Vendor.LongestName"];
    Tree {
        listing: Listing::new(files.keys().map(|path| (path, 0o100_644))),
        files: Files(files),
        cfg: Layers { forbid: vec![rule("all", &["**"], &externals)], ..Layers::default() },
        unity: None,
    }
}

impl Tree {
    fn ask(&self) -> FenceResult<(Resolution, Vec<Reference>)> {
        let included = self.files.0.keys().filter(|path| !path.ends_with(".g.cs"));
        let mut files: Vec<_> = included.map(|path| facts(path)).collect();
        // The answer may not depend on the order.
        files.reverse();
        let (mut out, mut refs) = (Resolution::default(), vec![]);
        let ctx = Ctx { files: &files, cfg: &self.cfg, listing: &self.listing, read: &self.files, includes: &|_| true, unity: self.unity.as_ref() };
        Native.layers(&ctx, &mut out, &mut refs)?;
        Ok((out, refs))
    }

    /// `file: operand > owners`, with `?` where there may be more owners.
    fn lines(&self) -> Vec<String> {
        let (out, refs) = self.ask().unwrap();
        assert_eq!(out.layer_errors, BTreeSet::new());
        let line = |r: &Reference| {
            let unknown = r.unknown.then(|| "?".to_owned());
            let owners: Vec<_> = r.externals.iter().chain(&r.paths).cloned().chain(unknown).collect();
            format!("{}: {} > {}", r.source, r.operand, owners.join(" "))
        };
        refs.iter().map(line).collect()
    }

    /// The rule, file, cause and line of each error.
    fn errors(&self) -> Vec<(String, String, String, Option<u32>)> {
        let (out, _) = self.ask().unwrap();
        out.layer_errors.into_iter().map(|e| (e.rule, e.path, e.cause, e.line)).collect()
    }
}

fn facts(path: &str) -> FileFacts {
    FileFacts {
        reach: Default::default(),
        names: Default::default(),
        raw_path: path.into(),
        content_sha256: String::new(),
        dialect: LangDialect::CSharp,
        role: if path.ends_with("Tests.cs") { FileRole::Test } else { FileRole::Production },
        decode_mode: String::new(),
        line_count: 0,
        token_count: 0,
        bodies: vec![],
        imports: vec![],
        directives: vec![],
        errors: vec![],
        test_integrity: Default::default(),
        ignores: Default::default(),
    }
}

/// The owners that the only request in `use.cs` has beside the files of `others`.
fn used(src: &str, others: &[(&str, &str)]) -> Vec<String> {
    let lines = tree(others.iter().copied().chain([("use.cs", src)])).lines();
    lines.iter().filter_map(|line| line.strip_prefix("use.cs: ")).map(str::to_owned).collect()
}

#[test]
fn the_longest_known_prefix_names_what_comes_from_outside() {
    let mut files = tree([("use.cs", "using System.Net; Vendor.Sdk.Api.Run(); Vendor.Other.Run(); global::NUnit.Framework.Assert.Pass(); Nobody.Knows();")]);
    files.cfg.csharp = Some(Csharp { external_namespaces: vec!["Vendor".into(), "Vendor.Sdk".into()], ..Csharp::default() });
    assert_eq!(files.lines(), [
        "use.cs: System.Net > ns:System",
        "use.cs: Vendor.Sdk.Api.Run > ns:Vendor.Sdk",
        "use.cs: Vendor.Other.Run > ns:Vendor",
        "use.cs: global::NUnit.Framework.Assert.Pass > ns:NUnit",
    ]);
    // A rule that forbids a name is enough to know it.
    files.cfg.csharp = None;
    assert_eq!(files.lines().len(), 4);
    files.cfg.forbid = vec![rule("one", &[], &["ns:Vendor.Sdk"])];
    assert_eq!(files.lines(), ["use.cs: Vendor.Sdk.Api.Run > ns:Vendor.Sdk"]);
    // No known name is longer than this one.
    let mut files = tree([("use.cs", "Vendor.LongestName.Run();")]);
    files.cfg.csharp = Some(Csharp { external_namespaces: vec!["Vendor.LongestName".into()], ..Csharp::default() });
    assert_eq!(files.lines(), ["use.cs: Vendor.LongestName.Run > ns:Vendor.LongestName"]);
}

#[test]
fn a_declaration_hides_outside_names_but_not_those_of_the_editor() {
    let local = [("lib.cs", "namespace System { class Api { } } namespace UnityEditor { class Api { } }")];
    assert_eq!(used("System.Api.Run();", &local), ["System.Api.Run > lib.cs"]);
    assert_eq!(used("UnityEditor.Api.Run();", &local), ["UnityEditor.Api.Run > ns:UnityEditor lib.cs"]);
}

#[test]
fn each_form_takes_what_the_compiler_takes() {
    let lib = [("lib.cs", "namespace N.M { class T { } } namespace N { class R { } }")];
    for (src, owners) in [
        ("using N;", "N > lib.cs"),
        ("using N.M;", "N.M > lib.cs"),
        ("using N.M.T;", "N.M.T > ?"),
        ("using static N.M.T;", "N.M.T > lib.cs"),
        ("using static N.M;", "N.M > ?"),
        ("using A = N.M;", "A = N.M > lib.cs"),
        ("using A = N.M.T;", "A = N.M.T > lib.cs"),
        ("using A = (int, N.M.T);", "A = (int, N.M.T) > lib.cs"),
        ("N.M.T.Run().More();", "N.M.T.Run > lib.cs"),
        ("global::N.X();", "global::N.X > lib.cs"),
    ] {
        assert_eq!(used(src, &lib)[0], owners, "{src}");
    }
    for src in ["X.Y();", "global::X.Y();", "using X;", "using static X.Y;", "using A = X.Y<int>;"] {
        assert_eq!(used(src, &lib), [""; 0], "{src}");
    }
}

#[test]
fn a_conditional_declaration_does_not_end_the_search() {
    let outer = ("outer.cs", "namespace Db { class Conn { } }");
    let src = "namespace App { class C { Db.Conn x; } }";
    let inner = "namespace App.Db { class Conn { } }";
    assert_eq!(used(src, &[outer, ("inner.cs", inner)]), ["Db.Conn > inner.cs"]);
    let maybe = format!("#if X\n{inner}\n#endif");
    assert_eq!(used(src, &[outer, ("inner.cs", &maybe)]), ["Db.Conn > inner.cs outer.cs"]);
    // One certain declaration is enough, whichever file has it.
    assert_eq!(used(src, &[outer, ("a.cs", &maybe), ("b.cs", inner)]), ["Db.Conn > a.cs b.cs"]);
    assert_eq!(used(src, &[outer, ("a.cs", inner), ("b.cs", &maybe)]), ["Db.Conn > a.cs b.cs"]);
}

#[test]
fn what_an_inner_line_opens_for_certain_ends_the_search() {
    let files = [LIBRARIES[1], ("root.cs", "class Conn { }")];
    let src = |line: &str| format!("namespace App {{\n{line}\nclass C {{ void F() {{ Conn.Open(); }} }} }}");
    assert_eq!(used(&src("using Safe;"), &files), ["Safe > safe.cs", "Conn.Open > safe.cs"]);
    assert_eq!(used(&src("#if X\nusing Safe;\n#endif"), &files), ["Safe > safe.cs", "Conn.Open > root.cs safe.cs"]);
}

#[test]
fn lines_beside_each_other_do_not_see_each_other() {
    let lib = [("lib.cs", "namespace N.M { class T { } } namespace N { class R { } }")];
    assert_eq!(used("using N; using M;", &lib), ["N > lib.cs"]);
    assert_eq!(used("using A = N; namespace X { using static A.M.T; class C { T.U x; } }", &lib), [
        "A = N > lib.cs", "A.M.T > lib.cs",
    ]);
}

const LIBRARIES: [(&str, &str); 2] = [
    ("db.cs", "namespace Db { class Conn { } }"),
    ("safe.cs", "namespace Safe { class Conn { } }"),
];

#[test]
fn a_global_alias_of_another_file_hides_nothing_unless_both_are_compiled_together() {
    let globals = ("globals.cs", "global using Db = Safe;");
    let mut files = tree(LIBRARIES.into_iter().chain([globals, ("use.cs", "Db.Conn.Open();")]));
    assert_eq!(files.lines(), ["globals.cs: Db = Safe > safe.cs", "use.cs: Db.Conn.Open > db.cs safe.cs"]);

    let same_file = format!("{} Db.Conn.Open();", globals.1);
    assert_eq!(used(&same_file, &LIBRARIES)[1], "Db.Conn.Open > safe.cs");

    let owners = |pairs: &[(&str, &str)]| pairs.iter().map(|&(path, name)| (path.to_owned(), name.to_owned())).collect();
    files.unity = Some(UnityIndex { owners: owners(&[("globals.cs", "Game"), ("use.cs", "Game")]), ..UnityIndex::default() });
    assert_eq!(files.lines()[1], "use.cs: Db.Conn.Open > safe.cs");
    let (_, refs) = files.ask().unwrap();
    assert_eq!(refs[1].site, (1, 0, "cs-qualified".into(), "Game".into()));
    // A script without an assembly shares no line with anybody.
    for pairs in [&[("globals.cs", "Game"), ("use.cs", "Tools")][..], &[("globals.cs", "Game")], &[("use.cs", "Game")], &[]] {
        files.unity = Some(UnityIndex { owners: owners(pairs), ..UnityIndex::default() });
        assert_eq!(files.lines()[1], "use.cs: Db.Conn.Open > db.cs", "{pairs:?}");
    }
}

#[test]
fn a_name_behind_an_alias_is_found_or_uncertain_but_never_lost() {
    assert_eq!(used("extern alias A; class C { A::Db.Conn x; }", &LIBRARIES), ["A::Db.Conn > ?"]);
    assert_eq!(used("class C { A::Db.Conn x; }", &LIBRARIES), ["A::Db.Conn > ?"]);
    assert_eq!(used("using A = Safe; class C { A::Conn x; }", &LIBRARIES), ["A = Safe > safe.cs", "A::Conn > safe.cs"]);
    // `Db` is no alias here, so the namespace of that name does not count.
    assert_eq!(used("class C { Db::Conn x; }", &LIBRARIES), ["Db::Conn > ?"]);
    assert_eq!(used("global using A = Safe; class C { A::Conn x; }", &LIBRARIES)[1], "A::Conn > safe.cs");
}

#[test]
fn a_file_that_the_policy_leaves_out_declares_names_and_asks_for_none() {
    let files = tree([("lib.g.cs", "using System; namespace N { class T { } }"), ("use.cs", "N.T.Run();")]);
    assert_eq!(files.lines(), ["use.cs: N.T.Run > lib.g.cs"]);
}

#[test]
fn a_test_asks_like_any_other_file() {
    assert_eq!(tree([("lib.cs", "namespace N { class T { } }"), ("UseTests.cs", "using N;")]).lines(), ["UseTests.cs: N > lib.cs"]);
}

#[test]
fn a_reference_keeps_its_place_and_the_guard_of_the_editor() {
    let files = tree([("lib.cs", "namespace N { class T { } }"), ("use.cs", "/* é */ using N;\n#if UNITY_EDITOR\nusing X = N;\n#endif")]);
    let (_, refs) = files.ask().unwrap();
    let places: Vec<_> = refs.into_iter().map(|r| (r.site, r.editor_guard)).collect();
    let site = |line, offset, form: &str| (line, offset, form.to_owned(), String::new());
    assert_eq!(places, [(site(1, 8, "cs-import"), false), (site(3, 34, "cs-alias"), true)]);
}

#[test]
fn errors_stand_beside_what_was_found_and_reach_every_rule_that_names_the_file() {
    let mut files = tree([
        ("bad.g.cs", &b"using ;\nclass"[..]), ("lone.cs", b"// x\rusing System;"), ("nul.cs", b"\0"), ("text.cs", b"\xff"),
    ]);
    files.cfg.forbid.push(rule("second", &["none/**"], &[]));
    files.listing.blocked.insert("link.CS".into(), "symlink".into());
    files.listing.blocked.insert("link.py".into(), "symlink".into());
    let (_, refs) = files.ask().unwrap();
    assert_eq!(refs.iter().map(|r| (r.source.as_str(), r.site.0)).collect::<Vec<_>>(), [("lone.cs", 2)]);
    let one = [
        ("bad.g.cs", "cs-incomplete-using", Some(1)), ("bad.g.cs", "cs-invalid-type", Some(2)), ("link.CS", "symlink", None),
        ("nul.cs", "nul-byte", None),
    ];
    let mut expected: Vec<_> = ["all", "second"].iter()
        .flat_map(|rule| one.map(|(path, cause, line)| ((*rule).to_owned(), path.to_owned(), cause.to_owned(), line)))
        .collect();
    let mut errors = files.errors();
    expected.sort();
    errors.sort();
    assert_eq!(errors, expected);
}

#[test]
fn a_file_with_too_many_conditions_ends_the_check() {
    let files = tree([("deep.g.cs", "#if X\n".repeat(513) + &"#endif\n".repeat(513))]);
    assert!(files.ask().err().unwrap().to_string().contains("'deep.g.cs': cs-conditional-cap"));
}

#[test]
fn unity_leaves_out_hidden_folders_only_below_its_own() {
    let hidden = ["Assets/.x/a.cs", "Assets/Samples~/a.cs", "Packages/.x/a.cs"];
    let seen = ["Tools/.x/a.cs", "Assets/a.cs"];
    for path in hidden.iter().chain(&seen) {
        assert!(is_script(path, false), "{path}");
        assert_eq!(is_script(path, true), seen.contains(path), "{path}");
    }
    assert!(!is_script(".goodfence/a.cs", false) && !is_script("x/.git/a.cs", false) && !is_script("a.csx", false));
}

#[test]
fn a_namespace_can_stand_in_any_number_of_files() {
    let part = |n: usize| (format!("part{n:04}.cs"), "namespace App { class T { } }");
    let mut files = tree((0..600).map(part).chain([("use.cs".into(), "using App; class U { T x; }")]));
    let owners = |files: &Tree| -> Vec<Vec<String>> { files.ask().unwrap().1.into_iter().map(|r| r.paths).collect() };
    let found = owners(&files);
    assert_eq!(found.concat(), (0..600).map(|n| part(n).0).collect::<Vec<_>>());
    assert!(found.iter().all(|paths| paths.len() <= FEW_OWNERS));

    files.cfg.forbid = vec![rule("one", &["part0007.cs"], &[])];
    assert_eq!(owners(&files), [["part0007.cs"]]);
    // Nobody asks for these, so they take no room.
    files.cfg.forbid = vec![rule("other", &["none/**"], &[])];
    assert_eq!(owners(&files), [[""; 0]; 0]);
}

/// Deep names would cost the square of their depth if each part took all outer names again.
#[test]
fn deep_namespaces_are_declared_once() {
    const DEPTH: usize = 3000;
    let nested = |part: &str| format!("{}{}", format!("namespace {part} {{").repeat(DEPTH), "}".repeat(DEPTH));
    let ops = scan::read(&nested("a"));
    let mut symbols = Symbols::new(std::iter::empty(), std::iter::empty());
    symbols.add(0, false, &ops.declarations);
    let deepest = vec!["a"; DEPTH].join(".");
    let found = symbols.lookup(symbols::Form::Namespace, &deepest, 0).unwrap();
    assert_eq!(found.0.len(), deepest.len());
    assert!(found.1.into_iter().all(|owners| owners.files == [0]));
    assert!(symbols.lookup(symbols::Form::Namespace, "a.a", 0).unwrap().1.into_iter().all(|o| o.files == [0]));
}

/// Two folders share the namespace `N`, and `N.Child` is below it.
const SHARED: [(&str, &str); 4] = [
    ("Db/T.cs", "namespace N; public class T { }"), ("Ok/S.cs", "namespace N; public class S { }"),
    ("Db/Child.cs", "namespace N.Child; public class S { } public class Only { }"), ("Db/Box.cs", "namespace N; public class S<A> { }"),
];

/// The owners in `Db/` that a rule forbids to `Use.cs`.
fn forbidden(src: &str) -> Vec<String> {
    let mut files = tree(SHARED.into_iter().chain([("Use.cs", src)]));
    files.cfg.forbid = vec![rule("db", &["Db/**"], &[])];
    let owners = files.ask().unwrap().1.into_iter().filter(|r| r.source == "Use.cs").flat_map(|r| r.paths);
    let owners: BTreeSet<_> = owners.filter(|path| path.starts_with("Db/")).collect();
    owners.into_iter().collect()
}

#[test]
fn a_line_that_opens_a_namespace_leads_to_the_types_that_the_file_names() {
    assert_eq!(forbidden("using N; class U { S x; }"), [""; 0]);
    assert_eq!(forbidden("using N; class U { T x; }"), ["Db/T.cs"]);
    assert_eq!(forbidden("namespace U { using N; class U { T x; } }"), ["Db/T.cs"]);
    assert_eq!(forbidden("using P = N; class U { P::S x; P.S y; }"), [""; 0]);
    assert_eq!(forbidden("using P = N; class U { P::T x; }"), ["Db/T.cs"]);
    // A namespace inside is not open.
    assert_eq!(forbidden("using N; class U { Only x; Child.Only y; }"), [""; 0]);
    assert_eq!(forbidden("using N.Child; class U { }"), ["Db/Child.cs"]);
    // Other files have types there too, so nobody knows which of them this line is for.
    assert_eq!(forbidden("using N; class U { }"), [""; 0]);
    // The number of type arguments is a part of the name.
    assert_eq!(forbidden("using N; class U { S<int> x; }"), ["Db/Box.cs"]);
    assert_eq!(forbidden("class U { N.S x; }"), [""; 0]);
    assert_eq!(forbidden("class U { N.S<int> x; }"), ["Db/Box.cs"]);
}

/// Files that see an alias or a class of another file, all in one project.
#[test]
fn a_global_line_can_open_a_class_or_name_a_type() {
    let ask = |line: &str, src: &str| {
        let types = "namespace Db; public class T { } public static class Box { public class In { } }";
        let files = [("Db/T.cs", types), ("G.cs", line), ("App.csproj", SDK), ("Use.cs", src)];
        let (owners, doubts) = owners_in(&files);
        (owners.concat(), doubts)
    };
    let found = ("Db/T.cs".to_owned(), 0);
    assert_eq!(ask("global using static Db.Box;", "class U { In x; }"), found);
    assert_eq!(ask("global using P = Db.T;", "class U { P x; }"), found);
    assert_eq!(ask("global using P = Db.T[];", "class U { P x; }"), found);
    assert_eq!(ask("global using P = (Db.T, Db.Box.In);", "class U { P x; }"), found);
    assert_eq!(ask("#if X\nglobal using P = Db.T;\n#endif", "class U { P x; }"), (String::new(), 1));
    assert_eq!(ask("global using P = Db.T;", "class U { P x; class P { } }"), (String::new(), 0));
    assert_eq!(ask("global using P = int;", "class U { P x; }"), (String::new(), 0));
}

#[test]
fn a_call_leads_to_an_extension_method_if_nothing_else_has_the_name() {
    let ask = |line: &str, code: &str| {
        let files = [("ext.cs", "namespace N; static class E { public static int Touch<T>(this T x) => F(this); }"), ("ok.cs", "namespace N; class S { }")];
        let mut files = tree(files.into_iter().chain([("Use.cs", &*format!("{line} class U {{ N.S s; int F() => {code}; }}"))]));
        files.cfg.forbid = vec![rule("ext", &["ext.cs"], &[])];
        let (out, refs) = files.ask().unwrap();
        (refs.iter().filter(|r| r.paths.contains(&"ext.cs".to_owned())).count(), out.notices.len())
    };
    // Another file calls it without the line.
    let mut files = tree([("ext.cs", "namespace N; static class E { public static void Add(this int x) { } }"), ("ok.cs", "namespace N; class S { }"),
        ("other.cs", "class O { void F() { list.Add(1); } }"), ("Use.cs", "using N; class U { S s; void F() { list.Add(1); } }")]);
    files.cfg.forbid = vec![rule("ext", &["ext.cs"], &[])];
    let (out, refs) = files.ask().unwrap();
    assert_eq!((refs.iter().any(|r| r.paths.contains(&"ext.cs".to_owned())), out.notices.len()), (false, 1));
    assert_eq!(ask("using N;", "1.Touch()"), (1, 0));
    assert_eq!(ask("using N;", "x?.Touch<int>()"), (1, 0));
    // Here the name could be a method of the type itself.
    assert_eq!(ask("using N; class V { int Touch() => 1; }", "x.Touch()"), (0, 1));
    assert_eq!(ask("using N; interface V { int Touch(); }", "x.Touch()"), (0, 1));
    assert_eq!(ask("", "x.Touch()"), (0, 0));
    assert_eq!(ask("using N;", "x.Touch + Touch() + x.Other()"), (0, 0));
}

#[test]
fn a_script_in_an_old_encoding_is_read_like_the_compiler_does() {
    let old = |text: &str| text.chars().map(|c| u8::try_from(u32::from(c)).unwrap()).collect::<Vec<u8>>();
    let files = [("lib.cs", old("// für \u{85} using No.Body;\nnamespace Größe { public class T { } }")), ("use.cs", old("class U { Größe.T x; }")), ("new.cs", "class V { Größe.T x; }".into())];
    assert_eq!(tree(files).lines(), ["new.cs: Größe.T > lib.cs", "use.cs: Größe.T > lib.cs"]);
}

#[test]
fn a_project_can_name_its_scripts_one_by_one() {
    let lists = |scripts: &[&str]| {
        let items: String = scripts.iter().map(|path| format!("<Compile Include=\"..\\{path}\" />")).collect();
        SDK.replace("></", &format!("><PropertyGroup>{ONLY_NAMED}</PropertyGroup><ItemGroup>{items}</ItemGroup></"))
    };
    const ONLY_NAMED: &str = "<EnableDefaultCompileItems>false</EnableDefaultCompileItems>";
    let line = ("Shared/Globals.cs", "global using Db;");
    assert_eq!(opened(&[line, ("Ui/Ui.csproj", &lists(&["Ui\\A.cs", "Shared/Globals.cs", "Db/Conn.cs"]))]), certain());
    // The line is in no project with the use of the name.
    assert_eq!(opened(&[line, ("Ui/Ui.csproj", &lists(&["Ui/A.cs"])), ("X/X.csproj", &lists(&["Shared/Globals.cs"]))]), NOTHING);
    // A limit: nobody reads the pattern, so the line seems to be in no project.
    assert_eq!(opened(&[line, ("Ui/Ui.csproj", &lists(&["Ui/A.cs", "Shared/*.cs"]))]), NOTHING);
}

#[test]
fn a_name_of_which_only_the_namespace_is_known_forbids_nothing_by_itself() {
    assert_eq!(forbidden("class U { N.Generated x; }"), [""; 0]);
    assert_eq!(forbidden("class U { N.Child.Generated x; }"), ["Db/Child.cs"]);
    let inner = [("lib.cs", "namespace N.Child; class T { }"), ("use.cs", "global::N.Generated.Run();")];
    assert_eq!(tree(inner).lines(), [""; 0]);
    // Many repositories add a type to a namespace of the platform.
    let ask = |src: &str| {
        let mut files = tree([("Db/Index.cs", "namespace System.Text; public class Index { }"), ("Use.cs", src)]);
        files.cfg.forbid = vec![rule("db", &["Db/**"], &[]), rule("platform", &[], &["ns:System"])];
        files.lines()
    };
    assert_eq!(ask("using System.Text; class U { Encoding x; }"), ["Use.cs: System.Text > ns:System"]);
    assert_eq!(ask("using System.Text; class U { Index x; }"), ["Use.cs: System.Text > Db/Index.cs"]);
}

#[test]
fn types_around_a_name_come_first_also_from_another_part() {
    let part = ("part.cs", "namespace App; partial class Use { class Lib { public class T { } } class Own { } }");
    let files = [part, ("lib.cs", "namespace Lib; public class T { }"), ("Use.cs", "namespace App; partial class Use { Lib.T x; }")];
    assert_eq!(owners_in(&files).0, ["part.cs"]);
    let bare = ("Use.cs", "namespace App; partial class Use { Own x; }");
    assert_eq!(owners_in(&[part, ("App.csproj", SDK), bare]), (vec!["part.cs".into()], 0));
    // Without a project both files could belong to different programs.
    assert_eq!(owners_in(&[part, bare]), (vec![], 1));
    // A base class can bring a type of the same name, which comes before the namespace.
    let (state, base) = (("state.cs", "class State { }"), ("base.cs", "class Base { public class State { } }"));
    let ask = |src: &str| owners_in(&[state, base, ("App.csproj", SDK), ("Use.cs", src)]);
    assert_eq!(ask("class Use { State x; }"), (vec!["state.cs".into()], 0));
    assert_eq!(ask("class Use : Base { State x; }").1, 1);
}

#[test]
fn a_project_sees_only_the_projects_that_it_refers_to() {
    let refers = |to: &str| SDK.replace("></", &format!("><ItemGroup><ProjectReference Include=\"..\\{to}\\{to}.csproj\" /></ItemGroup></"));
    let (a, b, t) = (refers("B"), refers("C"), "namespace N; public class T { }");
    let ask = |more: &[(&str, &str)]| {
        let files = [("A/A.csproj", &*a), ("B/B.csproj", &*b), ("C/C.csproj", SDK), ("D/D.csproj", SDK), ("D/T.cs", t), ("A/Use.cs", "class Use { N.T x; }")];
        tree(files.into_iter().chain(more.iter().copied())).lines()
    };
    assert_eq!(ask(&[("C/T.cs", t)]), ["A/Use.cs: N.T > C/T.cs"]);
    // Nothing else has that name, so the project files cannot be the whole truth.
    assert_eq!(ask(&[]), ["A/Use.cs: N.T > D/T.cs"]);
    // The other kind of quotes says the same.
    let quoted = a.replace("Include=\"..\\B\\B.csproj\"", "Include = '..\\B\\B.csproj'");
    assert_eq!(ask(&[("C/T.cs", t), ("A/A.csproj", &quoted)]), ["A/Use.cs: N.T > C/T.cs"]);
    let unclear = refers("$(X)");
    assert_eq!(ask(&[("C/T.cs", t), ("B/B.csproj", &unclear)]), ["A/Use.cs: N.T > C/T.cs D/T.cs"]);
}

const SDK: &str = "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>";
const OPENS_DB: &str = "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Using Include=\"Db\" /></ItemGroup></Project>";
const USE: &str = "namespace Ui; class A { Conn c; }";

impl Tree {
    /// What the names without a dot in `Ui/` lead to, and how many of them are in doubt.
    fn opened(&self) -> (Vec<String>, usize) {
        let (out, refs) = self.ask().unwrap();
        let of_ui = refs.iter().filter(|r| r.source.starts_with("Ui/") && r.site.2 == "cs-name");
        (of_ui.map(|r| format!("{} > {}", r.operand, r.paths.join(" "))).collect(), out.notices.len())
    }
}

/// `files` beside the forbidden type and a use of it.
fn opened(files: &[(&str, &str)]) -> (Vec<String>, usize) {
    tree([("Db/Conn.cs", "namespace Db; public class Conn { }"), ("Ui/A.cs", USE)].into_iter().chain(files.iter().copied())).opened()
}

fn certain() -> (Vec<String>, usize) {
    (vec!["Conn > Db/Conn.cs".into()], 0)
}

const NOTHING: (Vec<String>, usize) = (vec![], 0);
const DOUBT: (Vec<String>, usize) = (vec![], 1);

#[test]
fn a_type_without_a_dot_is_seen_if_the_project_opens_its_namespace() {
    let line = ("Globals.cs", "global using Db;");
    assert_eq!(opened(&[("App.csproj", SDK), line]), certain());
    assert_eq!(opened(&[("App.csproj", OPENS_DB)]), certain());
    assert_eq!(opened(&[("Ui/Ui.csproj", OPENS_DB), ("Db/Db.csproj", SDK)]), certain());
    let props = "<Project><ItemGroup><Using Include=\"System;Db\" /></ItemGroup></Project>";
    assert_eq!(opened(&[("App.csproj", SDK), ("Directory.Build.props", props)]), certain());
    assert_eq!(opened(&[("App.csproj", &OPENS_DB.replace("<Item", "<!-- <Compile Remove=\"a\" /> --><Item"))]), certain());
    assert_eq!(opened(&[("App.csproj", &OPENS_DB.replace("Include=\"Db\"", "Include = 'Db'"))]), certain());
    // The project takes back what the shared properties open, but not what the shared targets open behind it.
    let takes_back = OPENS_DB.replace("Include", "Remove");
    assert_eq!(opened(&[("App.csproj", &takes_back), ("Directory.Build.props", props)]), DOUBT);
    assert_eq!(opened(&[("App.csproj", &takes_back), ("Directory.Build.targets", props)]), certain());
    // Nobody opens it, or only another project does.
    assert_eq!(opened(&[("App.csproj", SDK)]), NOTHING);
    assert_eq!(opened(&[("App.csproj", &OPENS_DB.replace("<Using", "<!-- <Using").replace("/><", "/> --><"))]), NOTHING);
    assert_eq!(opened(&[("X/X.csproj", OPENS_DB), ("Ui/Ui.csproj", SDK)]), NOTHING);
    assert_eq!(opened(&[("X/Globals.cs", line.1), ("X/X.csproj", SDK), ("Ui/Ui.csproj", SDK)]), NOTHING);
}

#[test]
fn a_name_that_may_have_another_owner_is_a_line_for_the_user() {
    let app = ("App.csproj", OPENS_DB);
    assert_eq!(opened(&[app, ("Globals.cs", "global using Safe;"), ("Safe/Conn.cs", "namespace Safe; class Conn { }")]), DOUBT);
    assert_eq!(opened(&[app, ("Base.cs", "class Base { public class Conn { } }")]), DOUBT);
    assert_eq!(opened(&[app, ("Old/Old.csproj", SDK), ("Old/Conn.cs", "namespace Db; class Conn { }")]), DOUBT);
    assert_eq!(opened(&[("App.csproj", SDK), ("Globals.cs", "#if X\nglobal using Db;\n#endif")]), DOUBT);
    // Without a project that is easy to read, nobody knows which files belong together.
    assert_eq!(opened(&[("Globals.cs", "global using Db;")]), DOUBT);
    assert_eq!(opened(&[app, ("Second.csproj", SDK), ("Globals.cs", "global using Db;")]), DOUBT);
    for change in ["<Compile Remove=\"Ui/**\" />", "<Import Project=\"x.props\" />", "<EnableDefaultCompileItems>false</EnableDefaultCompileItems>"] {
        assert_eq!(opened(&[("App.csproj", &OPENS_DB.replace("</Project>", &format!("{change}</Project>")))]), DOUBT, "{change}");
    }
    for (old, new) in [("<Using", "<Using Condition=\"'$(X)' > '1'\""), ("<ItemGroup", "<ItemGroup Condition=\"a\""), ("</Item", "<Using Remove=\"Db\" /></Item")] {
        assert_eq!(opened(&[("App.csproj", &OPENS_DB.replacen(old, new, 1))]), DOUBT, "{new}");
    }
}

#[test]
fn what_stands_closer_to_a_name_than_the_project_wins() {
    let ask = |src: &str| {
        let conn = ("Db/Conn.cs", "namespace Db; public class Conn { } public class Box<T> { }");
        tree([conn, ("App.csproj", OPENS_DB), ("Ui/A.cs", src)]).opened()
    };
    for own in [
        "namespace Ui; class A { Conn c; class Conn { } }",
        "class A<Conn> { Conn c; }",
        "class A { Conn F<Conn>(Conn c) { return c; } }",
        "using Conn = System.Int32; class A { Conn c; }",
        "class A { int Conn; int F(int x) => Conn + Conn * x + (Conn > 1 ? Conn : x); }",
        // Another number of type arguments is another type.
        "class A { Conn<int> c; Box b; Box<int, int> d; }",
    ] {
        assert_eq!(ask(own), NOTHING, "{own}");
    }
    assert_eq!(ask("class A { Box<List<int>> b; }").0, ["Box > Db/Conn.cs"]);
    assert_eq!(opened(&[("App.csproj", OPENS_DB), ("Ui/Conn.cs", "namespace Ui; class Conn { }")]).0, ["Conn > Ui/Conn.cs"]);
    // The line in the file is a reference already.
    assert_eq!(ask("using Db; class A { Conn c; }"), NOTHING);
    let named = |line: &str| {
        let files = [("Db/Conn.cs", "namespace X.Db; class Conn { }"), ("G.cs", "global using X.Db;"), ("App.csproj", SDK)];
        tree(files.into_iter().chain([("Ui/A.cs", format!("{line} namespace X {{ class A {{ Conn c; }} }}").as_str())])).opened()
    };
    assert_eq!((named("using X.Db;"), named("using Db;"), named("using b;")), (NOTHING, NOTHING, certain()));
    // Inside a namespace, what a library opens comes first.
    assert_eq!(ask("using Vendor; namespace Ui { class A { Conn c; } }"), certain());
    assert_eq!(ask("namespace Ui { using Vendor; class A { Conn c; } }"), DOUBT);
}

#[test]
fn in_unity_an_assembly_takes_the_place_of_a_project() {
    let mut files = tree([("Db/Conn.cs", "namespace Db; class Conn { }"), ("G.cs", "global using Db;"), ("Ui/A.cs", USE)]);
    let mut ask = |game: &[&str]| {
        files.unity = Some(UnityIndex { owners: game.iter().map(|path| ((*path).to_owned(), "Game".to_owned())).collect(), ..UnityIndex::default() });
        files.opened()
    };
    assert_eq!(ask(&["G.cs", "Ui/A.cs"]), certain());
    assert_eq!(ask(&["G.cs"]), NOTHING);
}

/// A limit: nothing in the repository tells which types these namespaces and classes of a library have.
#[test]
fn names_from_libraries_that_a_project_opens_are_not_seen() {
    let project = SDK.replace("></", "><PropertyGroup><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></");
    let mut files = tree([("App.csproj", project.as_str()), ("G.cs", "global using Vendor;"), ("Ui/A.cs", "class A { File f; Api a; }")]);
    files.cfg.csharp = Some(Csharp { external_namespaces: vec!["Vendor".into()], ..Csharp::default() });
    assert_eq!(files.opened(), NOTHING);
}

/// The owners of the only request in `Use.cs`, with the answer in doubt as `?`.
fn owners_in(files: &[(&str, &str)]) -> (Vec<String>, usize) {
    let (out, refs) = tree(files.iter().copied()).ask().unwrap();
    let last = refs.iter().rfind(|r| r.source == "Use.cs");
    let owners = last.map(|r| r.paths.iter().cloned().chain(r.unknown.then(|| "?".into())).collect());
    (owners.unwrap_or_default(), out.notices.len())
}

#[test]
fn an_attribute_can_leave_out_the_end_of_its_name() {
    const PLAIN: (&str, &str) = ("plain.cs", "namespace Lib; public class Mark { }");
    const LONG: (&str, &str) = ("long.cs", "namespace Lib; public class MarkAttribute : System.Attribute { }");
    const SHORT: (&str, &str) = ("short.cs", "namespace Lib; public class Mark : System.Attribute { }");
    let ask = |files: &[(&str, &str)], line: &str| owners_in(&[files, &[("Use.cs", &format!("{line} class Use {{ }}"))]].concat()).0;
    assert_eq!(ask(&[PLAIN, LONG], "[Lib.Mark]"), ["long.cs"]);
    assert_eq!(ask(&[LONG], "[Lib.Mark(1)]"), ["long.cs"]);
    assert_eq!(ask(&[PLAIN, LONG], "using L = Lib; [L::Mark]"), ["long.cs"]);
    assert_eq!(ask(&[PLAIN, LONG], "[Lib.@Mark]"), ["plain.cs"]);
    assert_eq!(ask(&[PLAIN, LONG], "[Lib.MarkAttribute]"), ["long.cs"]);
    assert_eq!(ask(&[SHORT], "[Lib.Mark]"), ["short.cs"]);
    assert_eq!(ask(&[SHORT, ("no.cs", "namespace Lib; public class MarkAttribute { }")], "[Lib.Mark]"), ["short.cs"]);
    // The compiler takes neither, so none is left out.
    assert_eq!(ask(&[SHORT, LONG], "[Lib.Mark]"), ["long.cs", "short.cs"]);
    // The base may stand in another part.
    let part = ("part.cs", "namespace Lib; partial class MarkAttribute { }");
    assert_eq!(ask(&[PLAIN, LONG, part], "[Lib.Mark]"), ["long.cs", "part.cs"]);

    let open = ("App.csproj", &*OPENS_DB.replace("Db", "Lib"));
    assert_eq!(ask(&[open, PLAIN, LONG], "[Mark]"), ["long.cs"]);
    assert_eq!(ask(&[open, SHORT], "[Mark]"), ["short.cs"]);
    assert_eq!(ask(&[open, PLAIN], "[Mark]"), [""; 0]);
    // Only an attribute of the file itself hides the other one.
    assert_eq!(ask(&[open, LONG], "class Mark { } [Mark]"), ["long.cs"]);
    assert_eq!(ask(&[open, LONG], "class MarkAttribute : System.Attribute { } [Mark]"), [""; 0]);
    assert_eq!(owners_in(&[open, SHORT, LONG, ("Use.cs", "[Mark] class Use { }")]), (vec![], 1));
}

#[test]
fn an_alias_for_the_whole_project_wins_only_if_no_other_project_can_take_the_file() {
    let types = [("other.cs", "namespace Other; public class Db { public class T { } }"), ("safe.cs", "namespace Safe; public class T { }")];
    let ask = |more: &[(&str, &str)]| owners_in(&[&types[..], &[("Use.cs", "class Use { Db.T x; }")], more].concat()).0;
    let lines = ("G.cs", "global using Db = Safe; global using Other;");
    let both = ["other.cs", "safe.cs"];
    assert_eq!(ask(&[lines, ("App.csproj", SDK)]), ["safe.cs"]);
    // A project below takes none of these files.
    assert_eq!(ask(&[lines, ("App.csproj", SDK), ("x/X.csproj", SDK)]), ["safe.cs"]);
    assert_eq!(ask(&[lines]), both);
    let with = |line: &str| SDK.replace("></", &format!(">{line}</"));
    for (path, line) in [
        ("x/X.csproj", "<ItemGroup><Compile Include=\"../Use.cs\" /></ItemGroup>"), ("x/X.csproj", "<Import Project=\"y.props\" />"),
        ("App2.csproj", ""), ("Directory.Build.props", "<DefaultItemExcludes>G.cs</DefaultItemExcludes>"),
    ] {
        assert_eq!(ask(&[lines, ("App.csproj", SDK), (path, &with(line))]), both, "{path} {line}");
    }
    for path in ["obj/G.cs", "bin/G.cs", ".x/G.cs"] {
        assert_eq!(ask(&[(path, lines.1), ("App.csproj", SDK)]), both, "{path}");
    }
    assert_eq!(ask(&[("G.cs", "#if X\nglobal using Db = Safe;\n#endif\nglobal using Other;"), ("App.csproj", SDK)]), both);
    // The same for an alias in the project file.
    let named = with("<ItemGroup><Using Include=\"Safe\" Alias=\"Db\" /><Using Include=\"Other\" /></ItemGroup>");
    assert_eq!(ask(&[("App.csproj", &named)]), ["safe.cs"]);
    assert_eq!(ask(&[("App.csproj", &named), ("x/X.csproj", &with("<ItemGroup><Compile Include=\"../Use.cs\" /></ItemGroup>"))]), both);
}

#[test]
fn a_project_below_another_shares_its_files() {
    let files = [
        ("other.cs", "namespace Db; public class T { }"), ("safe.cs", "namespace Safe; public class T { }"), ("App.csproj", SDK), ("in/In.csproj", SDK),
        ("in/G.cs", "global using Db = Safe;"), ("in/Use.cs", "class Use { Db.T x; }"),
    ];
    let lines = tree(files).lines();
    assert!(lines.contains(&"in/Use.cs: Db.T > other.cs safe.cs".to_owned()), "{lines:?}");
}

#[test]
fn an_extern_alias_beside_a_name_does_not_make_it_uncertain() {
    let lib = [("lib.cs", "namespace Lib; public class T { }"), ("G.cs", "global using A = Lib;")];
    let ask = |src: &str| owners_in(&[&lib[..], &[("Use.cs", src)]].concat()).0;
    assert_eq!(ask("namespace Other { extern alias A; } namespace App { class Use { A::T x; } }"), ["lib.cs"]);
    assert_eq!(ask("namespace App { extern alias A; class Use { A::T x; } }"), ["?"]);
}

/// What `Ui/Use.cs` leads to beside `files`, if a rule forbids it `Db/`. A `?` is a finding, as the name could be there.
fn asked(src: &str, files: &[(&str, &str)]) -> Vec<String> {
    let mut files = tree([("Db/Conn.cs", "namespace App.Db; public class Conn { }"), ("Ui/Use.cs", src)].into_iter().chain(files.iter().copied()));
    files.cfg.forbid = vec![Rule { from: vec!["Ui/**".into()], ..rule("db", &["Db/**"], &[]) }];
    let (_, refs) = files.ask().unwrap();
    refs.iter().filter(|r| r.unknown || !r.paths.is_empty()).map(|r| format!("{} > {}", r.operand, if r.unknown { "?" } else { &r.paths[0] })).collect()
}

#[test]
fn a_namespace_that_nothing_here_could_declare_is_outside_whatever_its_name() {
    for name in ["Newtonsoft.Json", "Godot", "Xunit", "TMPro", "Unity.Mathematics", "UnityEditorInternal", "Nobody.Has.Heard.Of.It"] {
        let src = format!("using {name}; using static {name}.A; using B = {name}.B; class U {{ global::{name}.C c; }}");
        assert_eq!(asked(&src, &[("App.csproj", SDK)]), [""; 0], "{name}");
        let within = format!("namespace App.Ui {{ using {name}; class U {{ }} }}");
        assert_eq!(asked(&within, &[("App.csproj", SDK)]), [""; 0], "{name}");
        // A forbidden use beside it is found.
        assert_eq!(asked(&format!("using {name}; class U {{ App.Db.Conn c; }}"), &[]), ["App.Db.Conn > Db/Conn.cs"], "{name}");
    }
}

#[test]
fn a_namespace_that_a_build_or_an_unread_file_could_declare_is_unknown() {
    let root = SDK.replace("></", "><PropertyGroup><RootNamespace>Shop.Core</RootNamespace></PropertyGroup></");
    for (name, file) in [
        ("Shop.Core.Properties", ("a/X.csproj", &*root)),
        ("Shop.Resources", ("a/Shop.csproj", SDK)),
        ("Shop.Rpc", ("Db/x.proto", "option csharp_namespace = \"Shop.Rpc\";")),
        ("Shop.OrderItems", ("Db/x.proto", "syntax = \"proto3\";\npackage shop.order_items;")),
        ("Shop.Wire", ("Db/x.thrift", "namespace csharp Shop.Wire")),
        ("Shop.Made", ("Db/x.tt", "namespace Shop.Made { }")),
        // Something of the name is here, but no namespace, or only one above it.
        ("App.Db.Conn", ("a.txt", "")),
        ("Lone", ("Db/Lone.cs", "class Lone { }")),
        ("App.Db.Models", ("a.txt", "")),
    ] {
        assert_eq!(asked(&format!("using {name};"), &[file]), [format!("{name} > ?")], "{name}");
        assert_eq!(asked("using Vendor.Lib;", &[file]), [""; 0], "{name}");
    }
    // Tests often add a type to the namespace of their library.
    let stub = "namespace Vendor.Lib; class Stub { }";
    assert_eq!(asked("using Vendor.Lib.Inner;", &[("else/Stub.cs", stub)]), [""; 0]);
    assert_eq!(asked("using Vendor.Lib.Inner;", &[("Db/Stub.cs", stub)]), ["Vendor.Lib.Inner > ?"]);
    // A file with an error counts if the rule forbids it.
    let broken = "namespace Shop.Gen; class T { }\n\0";
    assert_eq!(asked("using Shop.Gen;", &[("Db/T.cs", broken)]), ["Shop.Gen > ?"]);
    assert_eq!(asked("using Shop.Gen;", &[("else/T.cs", broken)]), [""; 0]);
    // The same change can bring the namespace.
    assert_eq!(asked("using Shop.New; class U { T t; }", &[("Db/T.cs", "namespace Shop.New; public class T { }")]), ["Shop.New > Db/T.cs"]);
}

/// A project with `tags`, the packages and the projects that it refers to.
fn project(tags: &str, packages: &[&str], projects: &[&str]) -> String {
    let packages = packages.iter().map(|name| format!("<PackageReference Include=\"{name}\" Version=\"1\" />"));
    let projects = projects.iter().map(|name| format!("<ProjectReference Include=\"../{name}/{name}.csproj\" />"));
    let items: String = packages.chain(projects).collect();
    SDK.replace("></", &format!("><PropertyGroup>{tags}</PropertyGroup><ItemGroup>{items}</ItemGroup></"))
}

#[test]
fn a_namespace_that_the_repository_declares_is_never_that_of_a_package() {
    let (with, without) = (project("", &["Vendor.Lib"], &["Db"]), project("", &[], &["Db"]));
    let lib = ("Db/Lib.cs", "namespace Vendor.Lib; public class T { }");
    // The package is in the own project, in one that it does not refer to, or nowhere.
    for (ui, other) in [(&with, &without), (&without, &with), (&without, &without)] {
        let files = [("Ui/Ui.csproj", &**ui), ("Other/Other.csproj", &**other), ("Db/Db.csproj", SDK), lib];
        assert_eq!(asked("using Vendor.Lib; class U { Other x; }", &files), ["Vendor.Lib > Db/Lib.cs"], "{ui} {other}");
    }
    // The package is made here.
    for tag in ["PackageId", "AssemblyName"] {
        let db = project(&format!("<{tag}>Vendor.Local</{tag}>"), &[], &[]);
        let files = [("Ui/Ui.csproj", &*project("", &["Vendor.Local"], &["Db"])), ("Db/Db.csproj", &*db)];
        assert_eq!(asked("using Vendor.Local.Properties;", &files), ["Vendor.Local.Properties > ?"], "{tag}");
        let declared = [&files[..], &[("Db/Lib.cs", "namespace Vendor.Local; public class T { }")]].concat();
        assert_eq!(asked("using Vendor.Local;", &declared), ["Vendor.Local > Db/Lib.cs"], "{tag}");
    }
}

#[test]
fn a_package_counts_for_the_projects_that_refer_to_it() {
    let ask = |ui: &[&str], projects: &[&str], mid: &[&str]| {
        let (ui, mid) = (project("", ui, projects), project("", mid, &["Far"]));
        let far = project("", &["Vendor.Lib"], &[]);
        let files = [("Ui/Ui.csproj", &*ui), ("Mid/Mid.csproj", &*mid), ("Far/Far.csproj", &*far), ("Db/Lib.cs", "namespace Vendor.Lib; class T { }")];
        asked("using Vendor.Lib.Inner;", &files)
    };
    assert_eq!(ask(&["vendor.lib"], &[], &[]), [""; 0]);
    assert_eq!(ask(&[], &["Mid"], &[]), [""; 0]);
    assert_eq!(ask(&[], &[], &["Vendor.Lib"]), ["Vendor.Lib.Inner > ?"]);
    assert_eq!(ask(&["Vendor"], &[], &[]), [""; 0]);
    assert_eq!(ask(&["Vendor.Library"], &[], &[]), ["Vendor.Lib.Inner > ?"]);
}

#[test]
fn a_generated_namespace_is_found_beside_a_package_and_by_every_name_that_the_compiler_tries() {
    let ui = project("", &["Vendor.Prefix"], &["Db"]);
    let template = "<#@ import namespace=\"System.Linq\" #><#@ import namespace=\"Newtonsoft.Json\" #>namespace Vendor.Prefix.Generated { class M { } }";
    let files = [("Ui/Ui.csproj", &*ui), ("Db/Db.csproj", SDK), ("Db/Model.tt", template), ("Lib/V.cs", "namespace Vendor.Prefix; class V { }")];
    for (src, name) in [
        ("using Vendor.Prefix.Generated;", "Vendor.Prefix.Generated"),
        ("namespace Vendor.Prefix { using Generated; }", "Generated"),
        ("namespace Vendor.Prefix.Ui.Deep { using Generated; }", "Generated"),
        ("namespace Vendor.Prefix { using static Generated.M; }", "Generated.M"),
        ("namespace Vendor.Prefix { using X = Generated.M; }", "X = Generated.M"),
        ("using P = Vendor.Prefix; namespace N { using P.Generated; }", "P.Generated"),
    ] {
        let found = asked(src, &files);
        assert_eq!(found.last(), Some(&format!("{name} > ?")), "{src}: {found:?}");
    }
    // What stands around the line declares nothing of the name.
    for src in ["namespace Vendor.Prefix.Generated { using Other; using Newtonsoft.Json; }", "namespace N { using Generated; }", "using System.Linq;"] {
        assert_eq!(asked(src, &files), [""; 0], "{src}");
    }
    let broken = [("Db/T.cs", "namespace Shop.My_Gen; class T { }\n\0")];
    assert_eq!(asked("namespace Shop { using My_Gen; }", &broken), ["My_Gen > ?"]);
    assert_eq!(asked("namespace Shop.My_Gen { using Other; }", &broken), [""; 0]);
}

#[test]
fn only_a_schema_in_a_forbidden_folder_makes_a_doubt_of_a_name_of_the_platform() {
    let template = "namespace System.Linq { class M { } }";
    assert_eq!(asked("using System.Linq;", &[("Db/M.tt", template)]), ["System.Linq > ?"]);
    assert_eq!(asked("using System.Linq;", &[("else/M.tt", template)]), [""; 0]);
}

#[test]
fn a_submodule_in_a_forbidden_folder_could_declare_anything() {
    // Every project has the platform, so its names are no doubt.
    for (path, count) in [("Db/sub", 1), ("else/sub", 0)] {
        let mut files = tree([("Ui/Use.cs", "using Vendor.Lib; using System; using Microsoft.Win32;")]);
        files.cfg.forbid = vec![rule("db", &["Db/**"], &[])];
        files.listing.blocked.insert(path.into(), "gitlink".into());
        assert_eq!(files.ask().unwrap().1.iter().filter(|r| r.unknown).count(), count, "{path}");
    }
}

#[test]
fn a_rule_can_forbid_a_part_of_the_platform() {
    let ask = |src: &str, names: &[&str]| {
        let mut files = tree([("Use.cs", src)]);
        files.cfg.forbid = vec![rule("one", &[], names)];
        files.lines()
    };
    let http = "using System.Net.Http;";
    assert_eq!(ask(http, &["ns:System.Net.Http"]), ["Use.cs: System.Net.Http > ns:System.Net.Http"]);
    assert_eq!(ask(http, &["ns:System.Net.Http", "ns:System"]), ["Use.cs: System.Net.Http > ns:System ns:System.Net.Http"]);
    assert_eq!(ask(http, &["ns:System.Net"]), ["Use.cs: System.Net.Http > ns:System.Net"]);
    assert_eq!(ask("class U { System.Net.Http.HttpClient c; }", &["ns:System.Net.Http"]), ["Use.cs: System.Net.Http.HttpClient > ns:System.Net.Http"]);
    let paths = |src: &str| ask(src, &["ns:System.Net.Http"]).iter().filter(|line| line.contains("ns:")).count();
    assert_eq!(paths("using System.Net; using System.Net.Https; class U { System.Text.Encoding e; }"), 0);
    // This is a type in `System.Net`.
    assert_eq!(paths("class U { System.Net.Http x; }"), 0);
}

#[test]
fn a_type_in_a_project_that_is_not_referenced_hides_no_other() {
    let refers = SDK.replace("></", "><ItemGroup><ProjectReference Include=\"../Db/Db.csproj\" /></ItemGroup></");
    let projects = [("Db/Db.csproj", SDK), ("Old/Old.csproj", SDK), ("Ui/Ui.csproj", &*refers)];
    let ask = |lib: &str, line: &str, src: &str| {
        let files = [("Db/T.cs", lib), ("Old/T.cs", lib), ("Ui/G.cs", line), ("Ui/A.cs", src)];
        tree(projects.into_iter().chain(files)).opened()
    };
    let found = |name: &str| (vec![format!("{name} > Db/T.cs")], 0);
    let lib = "namespace Lib; public class T { }";
    assert_eq!(ask(lib, "global using Lib;", "class U { T x; }"), found("T"));
    assert_eq!(ask(lib, "global using P = Lib.T;", "class U { P x; }"), found("P"));
    // Also if another line opens the namespace of the other type.
    let files = [("Db/T.cs", lib), ("Old/T.cs", "namespace Past; public class T { }"), ("Ui/G.cs", "global using Lib; global using Past;")];
    assert_eq!(tree(projects.into_iter().chain(files).chain([("Ui/A.cs", "class U { T x; }")])).opened(), found("T"));
    let inner = "namespace Lib; public static class Box { public class In { } }";
    assert_eq!(ask(inner, "global using static Lib.Box;", "class U { In x; }"), found("In"));
}

#[test]
fn an_error_concerns_only_the_rules_that_name_the_file() {
    let ask = |path: &str| {
        let mut files = tree([(path, "class T { }\n#endif"), ("Ui/A.cs", "class A { }"), ("Db/B.cs", "class B { }")]);
        let one = Rule { from: vec!["Ui/**".into()], except_from: vec!["Ui/free/**".into()], ..rule("one", &["Db/**"], &[]) };
        files.cfg.forbid = vec![one, Rule { from: vec!["Web/**".into()], ..rule("two", &[], &["ns:System"]) }];
        files.errors().into_iter().map(|(rule, ..)| rule).collect::<Vec<_>>()
    };
    assert_eq!(ask("Ui/T.cs"), ["one"]);
    assert_eq!(ask("Db/T.cs"), ["one"]);
    assert_eq!(ask("Web/T.cs"), ["two"]);
    assert_eq!(ask("templates/T.cs"), [""; 0]);
    assert_eq!(ask("Ui/free/T.cs"), [""; 0]);
}

#[test]
fn broken_file_with_many_errors_is_read_once() {
    let measure = |repeats: usize| {
        let src = "namespace LiSingle();\n".repeat(repeats);
        let files = tree([("Db/a.cs", src.as_str())]);
        symbols::WORK.set(0);
        let (out, _) = files.ask().unwrap();
        assert!(!out.layer_errors.is_empty());
        (symbols::WORK.get(), src.len() as u64)
    };
    let ((w_s, b_s), (w_l, b_l)) = (measure(50), measure(200));
    assert!(w_s > 0 && w_l * b_s <= w_s * b_l * 2, "broken outside read: {w_s}/{b_s}B -> {w_l}/{b_l}B");
}

#[test]
fn deeply_nested_types_resolve_names_linearly() {
    let measure = |repeats: usize| {
        let body = " class Part { public static int Run() { return 0; ".repeat(repeats);
        let src = format!("namespace Lib.Deep.Er {{\npublic{body}}} }}\n}}\n");
        let files = tree([("Core/Part.cs", src.as_str())]);
        symbols::WORK.set(0);
        let _ = files.ask().unwrap();
        (symbols::WORK.get(), src.len() as u64)
    };
    let ((w_s, b_s), (w_l, b_l)) = (measure(40), measure(160));
    assert!(w_l * b_s <= w_s.max(1) * b_l * 2 || w_l <= b_l, "nested bare lookup: {w_s}/{b_s}B -> {w_l}/{b_l}B");
    // A nested type inside a generic outer class must still resolve from a sibling part.
    let part_a = "namespace N; partial class Box<T> { public enum Flag { A } }";
    let part_b = "namespace N; partial class Box<T> { Flag f; void F() { var x = Flag.A; } }";
    let lines = tree([("A.cs", part_a), ("B.cs", part_b)]).lines();
    assert!(lines.iter().any(|l| l == "B.cs: Flag.A > A.cs"), "{lines:?}");
}

#[test]
fn generic_type_beside_plain_same_name_finds_nested_type() {
    let ask = |files: &[(&str, &str)]| {
        let mut t = tree(files.iter().copied());
        t.cfg.forbid = vec![Rule { from: vec!["Api/**".into()], ..rule("no-domain", &["Domain/**"], &[]) }];
        t.lines()
    };
    let forbidden = [
        ("Domain/R.cs", "namespace S { public class Response { public enum Status { Ok } } }"),
        ("Api/R.cs", "namespace S { class Response<T> : Response { bool G() { return Status.Ok == 0; } } }"),
        ("Api/L.cs", "namespace S { class SomeOtherLongerName { } }"),
    ];
    assert!(ask(&forbidden).iter().any(|l| l == "Api/R.cs: Status.Ok > Domain/R.cs"), "{:?}", ask(&forbidden));

    let honest = [
        ("Api/Base.cs", "namespace S { public class Response { public enum Status { Ok } } }"),
        ("Api/R.cs", "namespace S { class Response<T> : Response { bool G() { return Status.Ok == 0; } } }"),
        ("Domain/S.cs", "namespace S { public enum Status { Ok } }"),
    ];
    assert!(ask(&honest).iter().all(|l| !l.contains("Domain/S.cs")), "{:?}", ask(&honest));

    // Two and three type parameters, nested in one another, and partial.
    for params in ["<T, U>", "<T, U, V>"] {
        let r1 = format!("namespace S {{ partial class Outer{params} {{ partial class Response{params} {{ }} }} }}");
        let r2 = format!("namespace S {{ partial class Outer{params} {{ partial class Response{params} : Outer.Response {{ bool G() {{ return Status.Ok == 0; }} }} }} }}");
        let got = ask(&[
            ("Domain/R.cs", "namespace S { public class Outer { public class Response { public enum Status { Ok } } } }"),
            ("Api/R1.cs", &r1),
            ("Api/R2.cs", &r2),
        ]);
        assert!(got.iter().any(|l| l == "Api/R2.cs: Status.Ok > Domain/R.cs"), "{params}: {got:?}");

        let got = ask(&[
            ("Api/Base.cs", "namespace S { public class Outer { public class Response { public enum Status { Ok } } } }"),
            ("Api/R1.cs", &r1),
            ("Api/R2.cs", &r2),
            ("Domain/S.cs", "namespace S { public enum Status { Ok } }"),
        ]);
        assert!(got.iter().all(|l| !l.contains("Domain/S.cs")), "{params}: {got:?}");
    }
}

#[test]
fn a_base_that_a_file_does_not_show_still_leads_to_its_types() {
    let of = |declaration: &str| format!("namespace S {{ {declaration} }}");
    let ask = |home: &str, shared: (&str, &str), head: &str, status: &str| {
        let (kind, user) = (if head.contains("interface") { "interface" } else { "class" }, of(&format!("{head} {{ bool G() {{ return Status.Ok == 0; }} }}")));
        let base = of(&format!("public {kind} R<T> {{ public enum Status {{ Ok }} }}"));
        let status = (format!("{status}/S.cs"), of("public enum Status { Ok }"));
        let files = [(format!("{home}/B.cs"), base), (shared.0.to_owned(), shared.1.to_owned()), ("Api/R.cs".to_owned(), user), status];
        let mut t = tree(files);
        t.cfg.forbid = vec![Rule { from: vec!["Api/**".into()], ..rule("no-domain", &["Domain/**"], &[]) }];
        t.lines()
    };
    let none = ("Shared/N.cs", "");
    // Where the base is a guess, the line names the type of the same name outside too.
    let names = |lines: &[String], owner: &str| {
        lines.iter().filter_map(|line| line.strip_prefix("Api/R.cs: Status.Ok > ")).any(|owners| owners.split(' ').any(|file| file == owner))
    };
    let part = |head: &str, end: &str| of(&format!("{head} : R<int> {{ }}")) + end;

    // Nobody can read the other part, or it is no file of C#. The own type behind it may be the right one too.
    for head in ["partial class R", "partial record R", "partial record class R", "partial interface R", "partial\n#region A\nclass R", "partial record\n#region A\nclass R"] {
        for shared in [("Shared/P.cs", &*part(head, "\0")), ("Shared/P.cs", &*part(head, "/*")), ("Shared/R.razor", "@inherits R<int>")] {
            let got = ask("Domain", shared, head, "Api");
            assert!(names(&got, "Domain/B.cs"), "{head:?} {shared:?}: {got:?}");
        }
    }
    // Every part can be read, and each kind of type with a base says so.
    for head in ["partial interface R", "partial class R", "partial record R"] {
        let got = ask("Domain", ("Shared/P.cs", &part(head, "")), head, "Api");
        assert!(names(&got, "Domain/B.cs"), "{head}: {got:?}");
    }
    let whole = ["interface R : R<int>", "class R\n#if A\n: R<int>\n#endif\n", "class R\n#region A\n: R<int>", "record R(int A)\n#region A\n: R<int>(A)", "class R\n#region A\n<T, U> : R<int>"];
    for head in whole {
        let got = ask("Domain", none, head, "Api");
        assert!(names(&got, "Domain/B.cs"), "{head:?}: {got:?}");
    }
}
