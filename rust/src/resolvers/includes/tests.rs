use super::*;
use crate::{
    authority::layers::Layers,
    facts_types::{FileFacts, FileRole, LangDialect, TestIntegrityFacts},
    resolvers::ctx::{Listing, Read},
};

/// Text by path. `->` in place of a text is a link. A text behind `OLD` has one byte for each character.
struct Tree<'a>(BTreeMap<&'a str, &'a str>);

impl Read for Tree<'_> {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        let bytes = |text: &&str| match text.strip_prefix("OLD") {
            Some(text) => text.chars().map(|ch| u8::try_from(u32::from(ch)).unwrap()).collect(),
            None => text.replace("NUL", "\0").into_bytes(),
        };
        Ok(paths.iter().map(|path| self.0.get(path).map(bytes)).collect())
    }
}

const ANY: &str = "from = ['**']\nto = ['**']";

/// What the resolver tells about the files with an ending of the language, except those below `vendor/`: a line
/// `source:line kind target (profiles)` for each edge of a rule, then `! path cause line` for each fault.
fn ask(lang: &Native, settings: &str, rule: &str, files: &[(&str, &str)]) -> FenceResult<(Vec<String>, Resolution)> {
    let rule = if rule.is_empty() { "forbid = []".into() } else { format!("[[forbid]]\nid = 'r'\nlangs = ['{}']\nreason = 'x'\n{rule}", lang.lang) };
    let cfg: Layers = toml::from_str(&format!("{rule}\n{settings}")).expect("settings");
    let tree = Tree(files.iter().copied().collect());
    let paths: Vec<_> = tree.0.iter().map(|(path, text)| ((*path).to_owned(), if *text == "->" { 0o120_000 } else { 0o100_644 })).collect();
    let listing = Listing::new(paths.iter().map(|(path, mode)| (path, *mode)));
    let dialect = if lang.lang == "hlsl" { LangDialect::Hlsl } else { LangDialect::Gdshader };
    let seeds = listing.files.keys().filter(|path| path.ends_with(lang.lang) && !path.starts_with("vendor/"));
    let facts: Vec<_> = seeds
        .map(|path| FileFacts {
            reach: Default::default(),
            names: Default::default(),
            raw_path: path.clone(),
            content_sha256: String::new(),
            dialect,
            role: FileRole::Production,
            decode_mode: String::new(),
            line_count: 0,
            token_count: 0,
            bodies: vec![],
            imports: vec![],
            directives: vec![],
            errors: vec![],
            ignores: vec![],
            test_integrity: TestIntegrityFacts::default(),
        })
        .collect();
    let ctx = Ctx { files: &facts, cfg: &cfg, listing: &listing, read: &tree, includes: &|_| true, unity: None };
    let (mut out, mut refs) = (Resolution::default(), Vec::new());
    lang.layers(&ctx, &mut out, &mut refs)?;
    assert!(refs.is_empty(), "the resolver judges its own includes");
    let edge = |(key, sites): (&crate::graph::LayerKey, &BTreeSet<crate::graph::LayerSite>)| {
        let target = if key.kind == "unresolved" { "?".into() } else { format!("{} {}", key.kind, key.target) };
        sites.iter().map(move |site| format!("{}:{} {target} ({})", key.source, site.0, site.3)).collect::<Vec<_>>()
    };
    let mut told: Vec<_> = out.layers.iter().flat_map(edge).collect();
    told.sort();
    told.extend(out.layer_errors.iter().map(|e| format!("! {} {} {}", e.path, e.cause, e.line.unwrap_or(0))));
    Ok((told, out))
}

fn told(lang: &Native, settings: &str, files: &[(&str, &str)]) -> Vec<String> {
    ask(lang, settings, ANY, files).expect("an answer").0
}

fn refusal(lang: &Native, settings: &str, rule: &str, files: &[(&str, &str)]) -> String {
    let refusal = ask(lang, settings, rule, files).err().expect("a refusal").to_string();
    refusal.strip_prefix("goodfence-baseline-invalid: ").expect("the rule of a refusal").into()
}

#[test]
fn an_exact_file_in_the_own_folder_ends_the_search() {
    let settings = "[hlsl]\ninclude_roots = ['r', 's']";
    let files = [("a/m.hlsl", "#include \"x.h\""), ("a/x.h", ""), ("r/x.h", ""), ("s/x.h", "")];
    assert_eq!(told(&HLSL, settings, &files), ["a/m.hlsl:1 path a/x.h (FLAT)"]);
    // `<x.h>` does not look there, and the first root ends the roots.
    let files = [("a/m.hlsl", "#include <x.h>"), ("a/x.h", ""), ("r/x.h", ""), ("s/x.h", "")];
    assert_eq!(told(&HLSL, settings, &files), ["a/m.hlsl:1 path r/x.h (FLAT)"]);
}

#[test]
fn quote_roots_are_for_quotes_and_come_first() {
    let settings = "[[hlsl.search]]\nid = 'p'\nfrom = ['**']\nquote_roots = ['q']\ninclude_roots = ['r']";
    let files = [("m.hlsl", "#include \"x.h\"\n#include <x.h>"), ("q/x.h", ""), ("r/x.h", "")];
    assert_eq!(told(&HLSL, settings, &files), ["m.hlsl:1 path q/x.h (p)", "m.hlsl:2 path r/x.h (p)"]);
}

#[test]
fn a_file_beside_an_includer_does_not_end_the_roots() {
    let settings = "[hlsl]\ninclude_roots = ['r']";
    let files = [("a/m.hlsl", "#include \"../b/n.h\""), ("b/n.h", "#include \"x.h\""), ("a/x.h", ""), ("r/x.h", "")];
    let edges = ["a/m.hlsl:1 path b/n.h (FLAT)", "b/n.h:1 path a/x.h (FLAT)", "b/n.h:1 path r/x.h (FLAT)"];
    assert_eq!(told(&HLSL, settings, &files), edges);
}

#[test]
fn folders_of_includers_reach_files_that_were_read_before_them() {
    // `c/deep.h` is read as a child of `b.h` before the folder `z` is known to lead there.
    let files = [
        ("a.hlsl", "#include \"b.h\""),
        ("b.h", "#include \"c/deep.h\""),
        ("c/deep.h", "#include \"late.h\""),
        ("z/m.hlsl", "#include \"../far/one.h\""),
        ("far/one.h", "#include \"../b.h\""),
        ("z/late.h", ""),
    ];
    assert!(told(&HLSL, "", &files).contains(&"c/deep.h:1 path z/late.h (FLAT)".into()));
}

#[test]
fn a_file_with_other_capitals_counts_but_ends_nothing() {
    let settings = "[hlsl]\ninclude_roots = ['r']";
    let files = [("m.hlsl", "#include \"X.h\""), ("x.h", ""), ("r/X.h", "")];
    assert_eq!(told(&HLSL, settings, &files), ["m.hlsl:1 path r/X.h (FLAT)", "m.hlsl:1 path x.h (FLAT)"]);
    let files = [("m.hlsl", "#include \"e\u{301}.h\""), ("\u{c9}.h", "")];
    assert_eq!(told(&HLSL, "", &files), ["m.hlsl:1 path \u{c9}.h (FLAT)"]);
    let files = [("m.gdshader", "#include \"X.gdshaderinc\""), ("x.gdshaderinc", "")];
    assert_eq!(told(&GDSHADER, "", &files), ["m.gdshader:1 ? ()"]);
}

#[test]
fn profiles_are_joined_for_each_owner_and_the_evidence_names_all() {
    let search = |id: &str, root: &str| format!("[[hlsl.search]]\nid = '{id}'\nfrom = ['m.hlsl']\ninclude_roots = ['{root}']\n");
    let settings = [search("p1", "a"), search("p2", "b"), search("p3", "a"), search("p4", "c")].concat();
    let files = [("m.hlsl", "#include <x.h>"), ("a/x.h", ""), ("b/x.h", ""), ("c/y.h", "")];
    let (edges, out) = ask(&HLSL, &settings, ANY, &files).unwrap();
    assert_eq!(edges, ["m.hlsl:1 ? (p4)", "m.hlsl:1 path a/x.h (p1, p3)", "m.hlsl:1 path b/x.h (p2)"]);
    let details: Vec<_> = out.evidence.values().collect();
    let all = "hlsl-include operand '<x.h>', possible owners: path 'a/x.h', path 'b/x.h'";
    assert_eq!(details, [&format!("{all} (p1, p3)"), &format!("{all} (p2)"), &format!("{all} (p4)")]);
    assert_eq!(out.packages["hlsl:workspace"].unresolved, 1);
    let out = ask(&HLSL, "", ANY, &[("m.hlsl", "#include \"x.h\""), ("x.h", "")]).unwrap().1;
    assert_eq!(out.evidence.values().next().unwrap(), "hlsl-include operand '\"x.h\"', owner: path 'x.h' (FLAT)");
}

#[test]
fn mounts_decide_alone_also_when_the_file_is_missing() {
    let settings = "[hlsl]\ninclude_roots = ['r']\nmount = [{ prefix = '/Engine', root = 'e' }, { prefix = 'Packages/p', root = 'q' }]";
    for (name, owner) in [
        ("/Engine/x.h", "path e/x.h"),
        ("/Engine/none.h", "?"),
        ("/Engine", "?"),
        ("/Other/x.h", "?"),
        ("Packages/p/x.h", "path q/x.h"),
        ("Packages/o/x.h", "path Packages/o/x.h"),
        ("Assets/x.h", "path Assets/x.h"),
        ("Assets", "?"),
        // An ordinary name, so the roots count.
        ("Packages", "path r/Packages"),
    ] {
        let text = format!("#include \"{name}\"");
        let files = [
            ("m.hlsl", text.as_str()), ("e/x.h", ""), ("q/x.h", ""), ("r/Packages", ""), ("r/Assets", ""),
            ("Packages/o/x.h", ""), ("Packages/p/x.h", ""), ("Assets/x.h", ""),
        ];
        assert_eq!(told(&HLSL, settings, &files), [format!("m.hlsl:1 {owner} (FLAT)")], "{name}");
    }
    let files = [("m.hlsl", "#include \"Packages/p/x.h\""), ("Packages/p/x.h", ""), ("q/y.h", ""), ("e/y.h", ""), ("r/y.h", "")];
    assert_eq!(told(&HLSL, settings, &files), ["m.hlsl:1 ? (FLAT)"]);
    let files = [("m.hlsl", "#include \"Packages/p\""), ("Packages/p", ""), ("q/y.h", ""), ("e/y.h", ""), ("r/y.h", "")];
    assert_eq!(told(&HLSL, settings, &files), ["m.hlsl:1 ? (FLAT)"]);
}

#[test]
fn external_names_count_only_where_no_file_is_found() {
    let settings = "[hlsl]\nexternal_includes = ['SDK/**', 'Unity.cginc']";
    let text = "#include \"SDK/a.h\"\n#include <SDK/b.h>\n#include <Unity.cginc>\n#include <Unity.h>\n#include <SDK>";
    let files = [("m.hlsl", text), ("SDK/a.h", "")];
    let rule = "from = ['**']\nto_external = ['SDK/**']";
    let edges = ask(&HLSL, settings, rule, &files).unwrap().0;
    assert_eq!(edges, ["m.hlsl:2 external SDK/b.h (FLAT)", "m.hlsl:4 ? (FLAT)", "m.hlsl:5 ? (FLAT)"]);
}

#[test]
fn an_external_name_is_unknown_where_a_link_may_hide_the_file() {
    let search = |root: &str| format!("[hlsl]\ninclude_roots = ['{root}']\nexternal_includes = ['SDK/**']");
    let rule = "from = ['**']\nto = ['priv/**']\nto_external = ['SDK/**']";
    let files = [("m.hlsl", "#include <SDK/a.h>"), ("lnk", "->"), ("priv/SDK/a.h", ""), ("r/x.h", ""), ("s/y.h", ""), ("s/SDK", "->")];
    let edges = |root: &str| ask(&HLSL, &search(root), rule, &files).unwrap().0;
    let outside = "m.hlsl:1 external SDK/a.h (FLAT)";
    assert_eq!(edges("lnk"), ["m.hlsl:1 ? (FLAT)", outside, "! lnk symlink 0"]);
    assert_eq!(edges("s"), ["m.hlsl:1 ? (FLAT)", outside, "! s/SDK symlink 0"]);
    // The links stand beside this root, not on the way.
    assert_eq!(edges("r"), [outside]);
}

#[test]
fn an_external_name_is_unknown_where_a_folder_of_its_search_is_missing() {
    let rule = "from = ['**']\nto = ['priv/**']";
    let edges = |settings: &str, name: &str| {
        let settings = format!("[hlsl]\nexternal_includes = ['SDK/**', 'Packages/**']\n{settings}");
        let files = [("m.hlsl", &*format!("#include \"{name}\"")), ("near.h", ""), ("r/own.h", "")];
        let edges = ask(&HLSL, &settings, rule, &files).unwrap().0;
        edges.into_iter().filter(|edge| !edge.starts_with('!')).collect::<Vec<_>>()
    };
    let gone = "include_roots = ['gone', 'r']";
    let mount = "[[hlsl.mount]]\nprefix = 'Packages/p'\nroot = 'gone'";
    for (settings, name) in [(gone, "SDK/a.h"), (mount, "Packages/p/x.h")] {
        assert!(edges(settings, name).contains(&"m.hlsl:1 ? (FLAT)".into()), "{name}");
    }
    // Nobody looks for these in the missing folder, or the file is found without it.
    for (settings, name) in [("include_roots = ['r']", "SDK/a.h"), (gone, "near.h"), (gone, "own.h"), (mount, "Packages/q/x.h"), (mount, "SDK/a.h")] {
        assert!(!edges(settings, name).contains(&"m.hlsl:1 ? (FLAT)".into()), "{name}");
    }
}

#[test]
fn includes_that_only_the_build_knows_are_unresolved() {
    for text in ["#include X", "#include_next \"x.h\"", "#import \"x.h\"", "#embed \"x.h\"", "#include \"x.h??/\""] {
        let edges = told(&HLSL, "", &[("m.hlsl", text), ("x.h", "")]);
        assert!(!edges.is_empty() && edges.iter().all(|edge| edge == "m.hlsl:1 ? (FLAT)"), "{text}: {edges:?}");
    }
    let edges = told(&HLSL, "", &[("m.hlsl", "#include_with_pragmas \"x.h\"\n// ??=\n"), ("x.h", "")]);
    assert_eq!(edges, ["m.hlsl:1 path x.h (FLAT)", "m.hlsl:2 ? (FLAT)"]);
}

#[test]
fn every_branch_and_every_line_end_counts() {
    let files = [("m.hlsl", "#if 0\n#include \"x.h\"\n#endif\n// hi\r#include \"y.h\""), ("x.h", ""), ("y.h", "")];
    assert_eq!(told(&HLSL, "", &files), ["m.hlsl:2 path x.h (FLAT)", "m.hlsl:5 path y.h (FLAT)"]);
    let files = [("m.gdshader", "// \u{e9}\n#ifdef A\n#include \"x.gdshaderinc\"\n#endif"), ("x.gdshaderinc", "")];
    let (edges, out) = ask(&GDSHADER, "", ANY, &files).unwrap();
    assert_eq!(edges, ["m.gdshader:3 path x.gdshaderinc ()"]);
    assert_eq!(out.layers.values().next().unwrap().first().unwrap().1, 14, "characters, not bytes");
}

#[test]
fn a_fault_in_one_file_hides_nothing_in_another() {
    let files = [
        ("a.hlsl", "#include \"../x.h\"\n#include \"b.h\""),
        ("b.h", "#include \"ok.h\"\n#include \"c.h\" junk\n#include \"after.h\""),
        ("c.hlsl", "NUL"),
        ("d.hlsl", "#include \"link.h\"\n#include \"LINK.h\"\n#include \"ok.h\""),
        ("link.h", "->"),
        ("ok.h", ""),
        ("after.h", ""),
    ];
    let expected = [
        "a.hlsl:1 ? (FLAT)", "a.hlsl:2 path b.h (FLAT)", "b.h:1 path ok.h (FLAT)", "b.h:3 path after.h (FLAT)", "d.hlsl:1 ? (FLAT)",
        "d.hlsl:2 ? (FLAT)", "d.hlsl:3 path ok.h (FLAT)", "! ../x.h unsafe-path 0", "! b.h invalid-operand 2", "! c.hlsl nul-byte 0", "! link.h symlink 0",
    ];
    assert_eq!(told(&HLSL, "", &files), expected);
    let files_with_link = [("m.hlsl", "#include \"LINK/x.h\""), ("link", "->")];
    assert_eq!(told(&HLSL, "", &files_with_link), ["m.hlsl:1 ? (FLAT)", "! link symlink 0"]);
    // The rule does not ask about `b.h`, and nothing else is wrong with that file.
    let rule = "from = ['*.hlsl']\nto = ['none/**']";
    let edges = ask(&HLSL, "", rule, &files).unwrap().0;
    assert!(!edges.iter().any(|line| line.contains("invalid-operand")) && edges.contains(&"! c.hlsl nul-byte 0".into()));
}

#[test]
fn a_broken_line_hides_no_include_behind_it() {
    // A compiler skips the first of these lines in a branch that it does not take, and opens `x.h` in each text.
    for broken in [
        "#include \"u.h\" junk", "#include \"u.h", "#include <u.h", "#include", "#include \"\"", "#include X \"a", "#endif",
        "#if 1\n#else\n#else\n#endif", "#elif", "#if 1", "it's",
    ] {
        let text = format!("#include \"a.h\"\n#if 0\n{broken}\n#endif\n/* \u{e9}\n*/ %: include_with_pragmas <x.h>\n#import \"x.h\"");
        let line = 6 + broken.matches('\n').count();
        let edges = told(&HLSL, "[hlsl]\ninclude_roots = ['r']", &[("m.hlsl", &text), ("a.h", ""), ("r/x.h", "")]);
        let edges: Vec<_> = edges.into_iter().filter(|edge| !edge.starts_with('!')).collect();
        let mut expected = vec!["m.hlsl:1 path a.h (FLAT)".into(), format!("m.hlsl:{line} path r/x.h (FLAT)"), format!("m.hlsl:{} ? (FLAT)", line + 1)];
        // Clang opens what `X` names.
        if broken.contains('X') {
            expected.push("m.hlsl:3 ? (FLAT)".into());
        }
        expected.sort();
        assert_eq!(edges, expected, "{broken}");
    }
    for broken in ["#include \"u\" junk", "#include \"u", "#include <u>", "#include", "#if", "#endif", "#else x", "#if 1", "it's", "#ifdef 1\n#endif"] {
        let text = format!("#include \"a\"\n#if 0\n{broken}\n#endif\n/* \u{e9}\n*/ #include \"x\"");
        let edges = told(&GDSHADER, "", &[("m.gdshader", &text), ("a", ""), ("x", "")]);
        let line = 6 + broken.matches('\n').count();
        let found: Vec<_> = edges.iter().filter(|edge| !edge.starts_with('!')).collect();
        assert_eq!(found, ["m.gdshader:1 path a ()", &format!("m.gdshader:{line} path x ()")], "{broken}");
        assert_eq!(edges.len(), 3, "one fault is told: {edges:?}");
    }
}

#[test]
fn a_file_behind_a_broken_line_is_judged_though_no_rule_asks_about_the_line() {
    let files = [
        ("m.hlsl", "#include \"vendor/bridge\""),
        ("vendor/bridge", "#if 0\n#include \"unused.h\" junk\n#endif\n#include \"shared\" junk"),
        ("vendor/shared", "#include \"../private/x.h\""),
        ("private/x.h", ""),
    ];
    let rule = "from = ['*.hlsl', 'vendor/shared']\nto = ['private/**']";
    assert_eq!(ask(&HLSL, "", rule, &files).unwrap().0, ["vendor/shared:1 path private/x.h (FLAT)"]);
}

#[test]
fn a_name_counts_whatever_stands_behind_it() {
    let files = [("m.hlsl", "#include \"x.h\" \"y\"\n#include <x.h> \"y\"\n#include \"none.h\" y"), ("x.h", "")];
    let edges = ["m.hlsl:1 path x.h (FLAT)", "! m.hlsl invalid-operand 1"];
    assert_eq!(told(&HLSL, "", &files), edges, "a missing file adds nothing to the fault");
}

#[test]
fn a_limit_behind_a_broken_line_refuses_an_answer() {
    let long = format!("#include\n#include \"{}\"", "a".repeat(8192));
    assert_eq!(refusal(&HLSL, "", ANY, &[("m.hlsl", &long)]), "'m.hlsl': layer-operand-cap");
    assert_eq!(refusal(&GDSHADER, "", ANY, &[("m.gdshader", &long)]), "'m.gdshader': layer-operand-cap");
}

#[test]
fn an_open_comment_is_told_behind_another_fault() {
    let rule = "from = ['*.hlsl']\nto = ['**']";
    let files = [("m.hlsl", "#include \"b\""), ("b", "#include\n/* #include \"x.h\""), ("x.h", "")];
    let edges = ["m.hlsl:1 path b (FLAT)", "! b cpp-unterminated-comment 2"];
    assert_eq!(ask(&HLSL, "", rule, &files).unwrap().0, edges);
}

#[test]
fn a_file_in_an_old_encoding_is_read_and_its_names_are_found() {
    // `\u{85}` ends no line there, and `\u{8a}` is another letter than in Latin-1.
    let text = "OLD// f\u{fc}r \u{ff} \u{85} #include \"no.h\"\r\n#include \"Gr\u{f6}\u{df}e.h\"\r#include \"\u{8a}.h\"";
    let files = [("m.hlsl", text), ("Gr\u{f6}\u{df}e.h", "OLD// \u{e9}\n#include \"x.h\""), ("\u{160}.h", ""), ("x.h", "")];
    let edges = ["Gr\u{f6}\u{df}e.h:2 path x.h (FLAT)", "m.hlsl:2 path Gr\u{f6}\u{df}e.h (FLAT)", "m.hlsl:3 path \u{160}.h (FLAT)"];
    assert_eq!(told(&HLSL, "", &files), edges);
    let files = [("m.hlsl", "OLD\u{ef}\u{bb}\u{bf}#include \"x.h\" // \u{e9}"), ("x.h", "")];
    assert_eq!(told(&HLSL, "", &files), ["m.hlsl:1 path x.h (FLAT)"]);
    let files = [("m.gdshader", "OLD// \u{e9}\n#include \"\u{e9}\""), ("\u{e9}", "")];
    assert_eq!(told(&GDSHADER, "", &files), ["m.gdshader:2 path \u{e9} ()"]);
}

#[test]
fn bytes_that_are_no_text_are_named() {
    for (text, cause) in [
        ("OLD\u{ff}", "invalid-utf8"),
        ("OLD// \u{e9}\u{1}", "invalid-utf8"),
        ("OLD// \u{e9}\0", "invalid-utf8"),
        ("NUL", "nul-byte"),
    ] {
        assert_eq!(told(&HLSL, "", &[("m.hlsl", text), ("x.h", "")]), [format!("! m.hlsl {cause} 0")], "{text:?}");
    }
}

#[test]
fn a_file_that_is_no_clean_text_hides_no_include() {
    for (text, cause) in [
        ("NUL#include \"x.h\"", "nul-byte"),
        ("OLD// \u{ff}\n#include \"x.h\"", "invalid-utf8"),
        ("OLD// \u{e9}\u{1}\n#include \"x.h\"", "invalid-utf8"),
        // The second byte of a Japanese letter. Some compilers join the next line to it, and others do not.
        ("OLD// \u{95}\\ \n#include \"x.h\"", "invalid-utf8"),
        ("OLD#define X \u{95}\\\n#include \"x.h\"", "invalid-utf8"),
    ] {
        for (lang, file) in [(&HLSL, "m.hlsl"), (&GDSHADER, "m.gdshader")] {
            let told = told(lang, "", &[(file, text), ("x.h", "")]);
            let line = 1 + text.matches('\n').count();
            assert!(told[0].starts_with(&format!("{file}:{line} path x.h ")), "{text:?} {told:?}");
            assert_eq!(told[1..], [format!("! {file} {cause} 0")], "{text:?}");
        }
    }
    // Only a compiler that joins the lines sees this one.
    let told = told(&HLSL, "", &[("m.hlsl", "OLD#include \u{95}\\\n\"x.h\""), ("x.h", "")]);
    assert!(told.iter().any(|line| line.starts_with("m.hlsl:1 ?")), "{told:?}");
}

#[test]
fn a_letter_in_utf8_stays_one_beside_a_stray_byte() {
    let text = String::from_utf8("// \u{e9}\n#include \"\u{e9}.h\"".into()).unwrap();
    let bytes: String = "OLD".chars().chain(text.bytes().chain([0xe9]).map(char::from)).collect();
    assert_eq!(told(&HLSL, "", &[("m.hlsl", &bytes), ("\u{e9}.h", "")])[0], "m.hlsl:2 path \u{e9}.h (FLAT)");
}

#[test]
fn a_harmless_file_does_not_explain_an_include_that_a_link_may_take() {
    let settings = "[hlsl]\ninclude_roots = ['lnk', 'ok']";
    let files = [("src/m.hlsl", "#include <x.h>"), ("lnk", "->"), ("ok/x.h", "")];
    let edges = ["src/m.hlsl:1 ? (FLAT)", "src/m.hlsl:1 path ok/x.h (FLAT)", "! lnk symlink 0"];
    assert_eq!(told(&HLSL, settings, &files), edges);
    let settings = "[hlsl]\ninclude_roots = ['ok']";
    let files = [("src/m.hlsl", "#include \"x.h\""), ("src/x.h", "->"), ("ok/x.h", "")];
    let edges = ["src/m.hlsl:1 ? (FLAT)", "src/m.hlsl:1 path ok/x.h (FLAT)", "! src/x.h symlink 0"];
    assert_eq!(told(&HLSL, settings, &files), edges);
    // The folder of an includer that is only known later.
    let files = [("a/m.hlsl", "#include \"../b/n.h\""), ("b/n.h", "#include \"x.h\""), ("a/x.h", "->"), ("ok/x.h", "")];
    assert!(told(&HLSL, settings, &files).contains(&"b/n.h:1 ? (FLAT)".into()));
    // Nobody looks behind the first file.
    let files = [("src/m.hlsl", "#include \"x.h\""), ("src/x.h", ""), ("ok/x.h", "->"), ("ok/y.h", "")];
    assert_eq!(told(&HLSL, settings, &files), ["src/m.hlsl:1 path src/x.h (FLAT)"]);
}

#[test]
fn without_a_rule_a_fault_is_still_told() {
    let files = [("m.hlsl", "#include \"vendor/bridge\""), ("vendor/bridge", "NUL")];
    let (edges, out) = ask(&HLSL, "", "", &files).unwrap();
    assert_eq!(edges, ["! vendor/bridge nul-byte 0"]);
    assert_eq!(out.layer_errors.first().unwrap().rule, "");
    assert_eq!(refusal(&HLSL, "[hlsl]\ninclude_roots = ['none']", "", &files), "'none': engine-missing-root");
}

#[test]
fn settings_name_folders_that_are_there() {
    let files = [("m.hlsl", ""), ("a/x.h", "")];
    for (settings, folder) in [
        ("include_roots = ['b']", "b"),
        ("mount = [{ prefix = '/E', root = 'c' }]", "c"),
        ("search = [{ id = 'p', from = ['x'], include_roots = ['a'], quote_roots = ['d'] }]", "d"),
        ("include_roots = ['a/x.h']", "a/x.h"),
    ] {
        assert_eq!(told(&HLSL, &format!("[hlsl]\n{settings}"), &files), [format!("! {folder} engine-missing-root 0")]);
    }
}

#[test]
fn a_godot_include_stays_in_its_project() {
    let settings = "[gdshader]\nproject_root = 'game'";
    for (name, told_as) in [
        ("res://lib/x.gdshaderinc", vec!["game/s/m.gdshader:1 path game/lib/x.gdshaderinc ()"]),
        ("../lib/x.gdshaderinc", vec!["game/s/m.gdshader:1 path game/lib/x.gdshaderinc ()"]),
        ("x.gdshaderinc", vec!["game/s/m.gdshader:1 ? ()"]),
        ("../../out.gdshaderinc", vec!["game/s/m.gdshader:1 ? ()", "! ../../out.gdshaderinc unsafe-path 0"]),
        ("res://s/.././lib/x.gdshaderinc", vec!["game/s/m.gdshader:1 path game/lib/x.gdshaderinc ()"]),
        ("res://none/../lib/x.gdshaderinc", vec!["game/s/m.gdshader:1 path game/lib/x.gdshaderinc ()"]),
        ("res://s/../none", vec!["game/s/m.gdshader:1 ? ()", "! s/../none unsafe-path 0"]),
        ("res://s/../../game/lib/x.gdshaderinc", vec!["game/s/m.gdshader:1 ? ()", "! s/../../game/lib/x.gdshaderinc unsafe-path 0"]),
        ("res://../out.gdshaderinc", vec!["game/s/m.gdshader:1 ? ()", "! ../out.gdshaderinc unsafe-path 0"]),
    ] {
        let text = format!("#include \"{name}\"");
        let files = [("game/s/m.gdshader", text.as_str()), ("game/lib/x.gdshaderinc", ""), ("out.gdshaderinc", "")];
        assert_eq!(told(&GDSHADER, settings, &files), told_as, "{name}");
    }
    let files = [("games/m.gdshader", "#include \"x\""), ("games/x", ""), ("game/y", "")];
    assert_eq!(told(&GDSHADER, settings, &files), ["games/m.gdshader:1 ? ()", "! games unsafe-path 0"]);
}

#[test]
fn a_missing_folder_of_the_settings_hides_no_include() {
    let files = [
        ("a/m.hlsl", "#include \"x.h\"\n#include <y.h>\n#include \"/E/z.h\"\n#include \"q.h\""),
        ("a/x.h", ""), ("r/y.h", ""), ("z.h", ""), ("link", "->"),
    ];
    let search = |id: &str| format!("[[hlsl.search]]\nid = '{id}'\nfrom = ['**']\ninclude_roots = ['none', 'gone', 'link', 'r']\n");
    let settings = format!("{}{}[[hlsl.mount]]\nprefix = '/E'\nroot = 'none'", search("p"), search("q"));
    let expected = [
        "a/m.hlsl:1 path a/x.h (p, q)", "a/m.hlsl:2 ? (p, q)", "a/m.hlsl:2 path r/y.h (p, q)", "a/m.hlsl:3 ? (p, q)", "a/m.hlsl:4 ? (p, q)",
        "! gone engine-missing-root 0", "! link symlink 0", "! none engine-missing-root 0",
    ];
    assert_eq!(told(&HLSL, &settings, &files), expected, "each folder is told once");

    let files = [("a/m.gdshader", "#include \"../b/x\"\n#include \"res://b/x\""), ("b/x", "#include \"y\""), ("b/y", "")];
    let expected = [
        "a/m.gdshader:1 path b/x ()", "a/m.gdshader:2 path b/x ()", "b/x:1 path b/y ()", "! none engine-missing-root 0",
    ];
    assert_eq!(told(&GDSHADER, "[gdshader]\nproject_root = 'none'", &files), expected);
}

#[test]
fn broken_godot_lines_have_a_cause() {
    for (text, cause) in [
        ("#include <a>", "invalid-operand 1"),
        ("#include 'a'", "invalid-operand 1"),
        ("#include \"a\" b", "invalid-operand 1"),
        ("#include \"\"", "invalid-operand 1"),
        ("#include", "invalid-operand 1"),
        ("#if \"a", "gd-unterminated-string 1"),
        ("\n#ifdef 1\n#endif", "gd-invalid-conditional 2"),
        ("#if\n#endif", "gd-invalid-conditional 1"),
        ("#if A\n#else B\n#endif", "gd-invalid-conditional 2"),
        ("#if A\n#else\n#elif B\n#endif", "gd-unbalanced-conditional 3"),
        ("#endif", "gd-unbalanced-conditional 1"),
        ("#if A\n#if B\n#endif", "gd-unbalanced-conditional 1"),
        ("/* a", "cpp-unterminated-comment 1"),
    ] {
        assert_eq!(told(&GDSHADER, "", &[("m.gdshader", text)]), [format!("! m.gdshader {cause}")], "{text}");
    }
    let fine = "#if A\n#elif B // c\n#else /* d\n */\n#endif\n#define X \"y\"\n#include Y";
    assert_eq!(told(&GDSHADER, "", &[("m.gdshader", fine)]), ["m.gdshader:7 ? ()"]);
}

#[test]
fn limits_refuse_an_answer() {
    let open = "#if A\n".repeat(513);
    assert_eq!(refusal(&GDSHADER, "", ANY, &[("m.gdshader", &open)]), "'m.gdshader': gd-conditional-cap");
    assert_eq!(refusal(&HLSL, "", ANY, &[("m.hlsl", &open)]), "'m.hlsl': cpp-conditional-cap");
    let long = format!("#include \"{}\"", "a".repeat(8192));
    assert_eq!(refusal(&GDSHADER, "", ANY, &[("m.gdshader", &long)]), "'m.gdshader': layer-operand-cap");
    assert_eq!(refusal(&HLSL, "", ANY, &[("m.hlsl", &long)]), "'m.hlsl': layer-operand-cap");

    // 257 folders lead to the same file, and each has the file that it asks for.
    let owned = |count: usize| {
        let mut files = vec![("t/t.h".to_owned(), "#include \"x.h\"".to_owned())];
        for i in 0..count {
            files.push((format!("d{i}/m.hlsl"), "#include \"../t/t.h\"".into()));
            files.push((format!("d{i}/x.h"), String::new()));
        }
        files
    };
    let (fits, too_many) = (owned(256), owned(257));
    let files: Vec<_> = fits.iter().map(|(path, text)| (path.as_str(), text.as_str())).collect();
    assert_eq!(told(&HLSL, "", &files).len(), 512);
    let files: Vec<_> = too_many.iter().map(|(path, text)| (path.as_str(), text.as_str())).collect();
    assert_eq!(refusal(&HLSL, "", ANY, &files), "'t/t.h': layer-candidate-cap");
}

#[test]
fn a_circle_of_includes_ends() {
    let files = [("a.hlsl", "#include \"b/b.h\"\n#include \"a.hlsl\""), ("b/b.h", "#include \"../a.hlsl\"")];
    let edges = ["a.hlsl:1 path b/b.h (FLAT)", "a.hlsl:2 path a.hlsl (FLAT)", "b/b.h:1 path a.hlsl (FLAT)"];
    assert_eq!(told(&HLSL, "", &files), edges);
}
