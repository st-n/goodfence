//! The search for headers, asked without a repository.
use super::{types::*, *};
use crate::{
    authority::layers::{Layers, cpp::CppSearch},
    resolvers::ctx::{Listing, Read},
};

type Files = BTreeMap<String, Vec<u8>>;

struct Tree<'a>(&'a Files);

impl Read for Tree<'_> {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        Ok(paths.iter().map(|path| self.0.get(*path).cloned()).collect())
    }
}

/// Everything that a walk reports, in its order.
#[derive(Default)]
struct Heard {
    sources: Vec<String>,
    found: Vec<Candidates>,
    errors: Vec<LayerError>,
    notices: Vec<String>,
}

impl ClosureSink for Heard {
    fn error(&mut self, error: LayerError) -> FenceResult<()> {
        self.errors.push(error);
        Ok(())
    }
    fn source(&mut self, path: &str) {
        self.sources.push(path.into());
    }
    fn found(&mut self, found: Candidates) -> FenceResult<()> {
        self.found.push(found);
        Ok(())
    }
    fn notice(&mut self, text: String) {
        self.notices.push(text);
    }
}

/// One state of a repository with its policy.
#[derive(Clone, Default)]
struct State {
    files: Files,
    /// Files that the policy leaves out.
    excluded: Vec<String>,
    links: Vec<String>,
    cfg: CppLayers,
    rules: Vec<Rule>,
}

impl State {
    fn with<T>(&self, ask: impl FnOnce(&Ctx<'_>) -> T) -> T {
        let regular = self.files.keys().map(|path| (path, 0o100_644));
        let listing = Listing::new(regular.chain(self.links.iter().map(|path| (path, 0o120_000))));
        let cfg = Layers { forbid: self.rules.clone(), cpp: Some(self.cfg.clone()), ..Layers::default() };
        let includes = |path: &str| !self.excluded.iter().any(|out| out == path);
        ask(&Ctx { files: &[], cfg: &cfg, listing: &listing, read: &Tree(&self.files), includes: &includes, unity: None })
    }

    fn walk(&self) -> FenceResult<Heard> {
        let mut heard = Heard::default();
        self.with(|ctx| scan_layers(ctx, &self.cfg, &self.rules, &mut heard))?;
        Ok(heard)
    }

    fn judge(&self) -> FenceResult<Resolution> {
        let mut out = Resolution::default();
        self.with(|ctx| Native.layers(ctx, &mut out, &mut vec![]))?;
        Ok(out)
    }

    fn closure(&self) -> FenceResult<BTreeSet<String>> {
        self.with(|ctx| profile_closure(ctx, &self.cfg, &self.rules))
    }
}

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

fn rule(id: &str, from: &str, to: &str) -> Rule {
    Rule {
        id: id.into(),
        langs: vec!["cpp".into()],
        from: words(from),
        from_role: None,
        to_role: None,
        except_from: vec![],
        to: words(to),
        to_external: vec![],
        dev: true,
        waivable: false,
        reason: "Keep private.".into(),
    }
}

/// The folders for quotes, for all includes and of the system, separated by `|`.
fn profile(id: &str, from: &str, folders: &str) -> CppSearch {
    let mut folders = folders.split('|').map(words);
    let mut next = || folders.next().unwrap_or_default();
    let (quote_roots, include_roots, system_roots) = (next(), next(), next());
    CppSearch { id: id.into(), from: words(from), quote_roots, include_roots, system_roots, entry_root: None }
}

/// Files from `path: text` lines. In the text, `;;` ends a line.
fn state(files: &str, search: &[CppSearch]) -> State {
    let file = |line: &str| {
        let (path, text) = line.trim().split_once(':').expect("path: text");
        (path.to_owned(), text.trim().replace(";;", "\n").into_bytes())
    };
    State {
        files: files.lines().filter(|line| !line.trim().is_empty()).map(file).collect(),
        cfg: CppLayers { search: search.to_vec(), ..CppLayers::default() },
        rules: vec![rule("boundary", "public/**", "bad/**")],
        ..State::default()
    }
}

/// `file[profile slot] target`, with the note instead of a target that is unknown.
fn lines(heard: &Heard) -> Vec<String> {
    let line = |Candidates { reference: r, slot }: &Candidates| {
        let slot = slot.as_ref().map_or(String::new(), |(id, slot)| format!("[{id} {}]", slot.map_or("-".into(), |s| s.to_string())));
        let names = r.externals.iter().map(|name| format!("<{name}>"));
        let ends = r.paths.iter().cloned().chain(names).collect::<Vec<_>>().join(" ");
        format!("{}{slot} {}", r.source, if r.unknown { format!("? {}", r.site.3) } else { ends })
    };
    heard.found.iter().map(line).collect()
}

fn edges(state: &State) -> Vec<String> {
    state.judge().unwrap().layers.keys().map(|key| format!("{} > {} {}", key.source, key.kind, key.target)).collect()
}

/// What Clang 21.1.8 opens with `-iquote q1 -iquote q2 -Icompat -Iinc -isystem system`.
#[test]
fn include_next_goes_on_behind_the_folder_that_gave_the_file() {
    for (start, wrapper, line, slot, expected) in [
        ("<bar.h>", "compat/bar.h", "#include \"foo.h\"", 2, "inc/foo.h"),
        ("<bar.h>", "compat/bar.h", "#include \"../other/foo.h\"", 2, "inc/foo.h"),
        ("\"foo.h\"", "q1/foo.h", "", 0, "q2/foo.h"),
        ("<foo.h>", "compat/foo.h", "", 2, "inc/foo.h"),
    ] {
        let search = [profile("p", "main.cc", "q1 q2|compat inc|system")];
        let mut state = state("q1/foo.h:\nq2/foo.h:\ncompat/foo.h:\ninc/foo.h:\nsystem/foo.h:", &search);
        state.files.insert("main.cc".into(), format!("#include {start}").into());
        let next = b"#include_next <foo.h>".to_vec();
        if line.is_empty() {
            state.files.insert(wrapper.into(), next);
        } else {
            state.files.insert(wrapper.into(), line.into());
            state.files.insert(if line.contains("other") { "other/foo.h" } else { "compat/foo.h" }.into(), next);
        }
        let heard = lines(&state.walk().unwrap());
        assert!(heard.iter().any(|l| l.contains(&format!("[p {slot}] {expected}"))), "{start} {wrapper} {line}: {heard:?}");
    }
}

#[test]
fn the_first_folder_wins_and_quotes_look_in_more_folders() {
    let search = [profile("p", "public/*", "q|b a|s")];
    let files = "public/m.cc: #include <x.h>;;#include \"x.h\";;#include <only.h>;;#include \"near.h\"
        a/x.h:\n b/x.h:\n q/x.h:\n q/only.h:\n s/s.h:\n public/near.h:\n q/near.h:";
    let heard = state(files, &search).walk().unwrap();
    let known = "cpp-root-evidence possible local owner 'q/only.h'";
    let expected = ["public/m.cc[p -] b/x.h", "public/m.cc[p -] q/x.h", &format!("public/m.cc[p -] ? {known}"), "public/m.cc[p -] public/near.h"];
    assert_eq!(lines(&heard), expected);
    assert_eq!(heard.found[0].reference.site.3, "slot 1 owner 'b/x.h'\nslot 2 shadow 'a/x.h'");
}

#[test]
fn a_header_is_asked_in_each_search_that_reaches_it() {
    let files = "one.cc: #include <h.h>\n two.cc: #include <h.h>\n public/h.h: #include <x.h>\n bad/x.h:\n ok/x.h:";
    let search = [profile("a", "one.cc", "|public bad"), profile("b", "two.cc", "|ok public")];
    let all = state(files, &search);
    let heard = lines(&all.walk().unwrap());
    assert!(heard.contains(&"public/h.h[a 0] bad/x.h".into()) && heard.contains(&"public/h.h[b 1] ok/x.h".into()), "{heard:?}");
    // The other search does not excuse the forbidden file, and does not make it doubtful.
    assert_eq!(edges(&all), ["public/h.h > path bad/x.h"]);
}

#[test]
fn only_a_unit_starts_again_without_a_profile() {
    for (extension, again) in [("C", true), ("cc", true), ("ixx", true), ("c++", true), ("c++m", true), ("C++M", true), ("hpp", false), ("inl", false), ("def", false)] {
        let files = format!("main.c: #include \"o.{extension}\"\n o.{extension}: #include MACRO");
        let heard = lines(&state(&files, &[profile("only", "main.c", "")]).walk().unwrap());
        let own = heard.iter().filter(|line| line.starts_with("o.")).count();
        assert_eq!(own, 1 + usize::from(again), "{extension}: {heard:?}");
    }
}

#[test]
fn the_questions_about_a_missing_header_keep_their_order() {
    type Change = fn(&mut CppLayers);
    let none: Change = |_| {};
    let cases: [(&str, Change, &str, &str); 20] = [
        ("<vector>", |c| c.internal_headers = words("vector"), "flat/vector", "? missing internal header"),
        ("<G.h>", |c| c.generated_headers = words("G.h"), "flat/G.h", "? tracked takeover 'flat/G.h'"),
        ("<config.h>", |c| c.external_headers = words("config.h"), "flat/config.h", "? cpp-root-evidence"),
        ("<vector>", none, "flat/vector", "? cpp-root-evidence"),
        ("<sub/G.h>", |c| c.generated_headers = words("sub/G.h"), "", "<sub/G.h>"),
        ("\"Foo.generated.h\"", |c| c.uht_generated_headers = true, "", "<Foo.generated.h>"),
        ("<Foo.generated.h>", |c| c.uht_generated_headers = true, "", "? invalid UHT"),
        ("\"Bar.generated.h\"", |c| c.uht_generated_headers = true, "", "? invalid UHT"),
        ("\"sdk/a.h\"", |c| c.external_headers = words("sdk/**"), "else/sdk/a.h", "<sdk/a.h>"),
        ("<string.h>", none, "else/string.h", "<string.h>"),
        ("<config.h>", none, "else/config.h", "? suffix evidence 'else/config.h'"),
        ("<dir/noext>", none, "else/dir/noext", "? suffix evidence"),
        ("<config.CPP>", none, "else/config.CPP", "<config.CPP>"),
        ("<config.H++>", none, "else/config.H++", "? suffix evidence"),
        ("<config.h>", none, "left/out/config.h", "<config.h>"),
        ("<out/a.inl>", none, "left/out/a.inl", "<out/a.inl>"),
        ("\"other\"", none, "", "? quoted header miss"),
        ("<other>", none, "", "<other>"),
        ("<./other>", none, "", "? noncanonical header miss"),
        ("<win/../C:/x>", none, "", "? noncanonical header miss"),
    ];
    for (operand, change, extra, expected) in cases {
        let mut state = state(&format!("Foo.h: #include {operand}\n win/keep:\n flat/keep:"), &[profile("p", "Foo.h", "|win")]);
        state.cfg.include_roots = words("flat");
        change(&mut state.cfg);
        state.files.extend(Some(extra).filter(|path| !path.is_empty()).map(|path| (path.to_owned(), vec![])));
        state.excluded = words("left/out/config.h left/out/a.inl");
        let heard = lines(&state.walk().unwrap());
        assert!(heard[0].starts_with(&format!("Foo.h[p -] {expected}")), "{operand}: {heard:?}");
    }
}

#[test]
fn the_macro_of_unreal_names_a_source_that_the_build_writes() {
    let of_header = "UE_INLINE_GENERATED_CPP_BY_NAME(Hero)";
    for (operand, is_unreal, extra, expected) in [
        (of_header, true, "", "<Hero.gen.cpp>"),
        (of_header, false, "", "? unsupported"),
        (of_header, true, "vendor/Hero.gen.cpp", "? tracked takeover 'vendor/Hero.gen.cpp'"),
        ("UE_INLINE_GENERATED_CPP_BY_NAME(Nobody)", true, "", "? unsupported"),
        ("OTHER_MACRO(Hero)", true, "", "? unsupported"),
    ] {
        for profiles in [vec![], vec![profile("p", "a.cpp", "|win")]] {
            let mut state = state(&format!("a.cpp: #include {operand}\n win/Hero.h:"), &profiles);
            state.cfg.uht_generated_headers = is_unreal;
            state.files.extend(Some(extra).filter(|path| !path.is_empty()).map(|path| (path.to_owned(), vec![])));
            let heard = lines(&state.walk().unwrap());
            assert!(heard[0].starts_with("a.cpp") && heard[0].contains(expected), "{operand} {is_unreal}: {heard:?}");
        }
    }
}

#[test]
fn a_header_that_many_lines_miss_is_looked_up_once() {
    let roots: Vec<String> = (0..1000).map(|n| format!("r{n}")).collect();
    let folders = roots.iter().map(|root| format!("{root}/keep:"));
    let text = folders.chain([format!("m.cc: {}", ["#include <gone.h>"; 25_000].join(";;"))]).collect::<Vec<_>>().join("\n");
    let search: Vec<_> = roots.chunks(250).enumerate().map(|(n, roots)| profile(&format!("p{n}"), "none/**", &format!("|{}", roots.join(" ")))).collect();
    // One lookup in each folder for each line would be 25,000,000, which is above the limit.
    let heard = state(&text, &search).walk().unwrap();
    assert_eq!(heard.found.len(), 25_000);
    assert!(heard.found.iter().all(|found| found.reference.externals == ["gone.h"]));
}

#[test]
fn in_unreal_an_unknown_header_is_named_in_both_forms() {
    for (operand, is_unreal, declared, expected) in [
        ("<Editor.h>", true, "", "? angle header miss"),
        ("\"Editor.h\"", true, "", "? quoted header miss"),
        ("<Editor.h>", true, "Editor.h", "<Editor.h>"),
        ("<vector>", true, "", "<vector>"),
        ("<Editor.h>", false, "", "<Editor.h>"),
    ] {
        for profiles in [vec![], vec![profile("p", "a.cpp", "|win")]] {
            let mut state = state(&format!("a.cpp: #include {operand}\n win/Hero.h:"), &profiles);
            state.cfg.uht_generated_headers = is_unreal;
            state.cfg.external_headers = words(declared);
            let heard = lines(&state.walk().unwrap());
            assert!(heard[0].contains(expected), "{operand} {is_unreal} {declared}: {heard:?}");
        }
    }
}

#[test]
fn without_profiles_every_folder_gives_a_candidate() {
    let mut state = state("public/m.cc: #include \"x.h\"\n public/x.h:\n bad/x.h:\n b/x.h:", &[]);
    state.cfg.include_roots = words("b public bad");
    assert_eq!(lines(&state.walk().unwrap()), ["public/m.cc public/x.h b/x.h bad/x.h"]);
    assert_eq!(edges(&state), ["public/m.cc > unresolved [\"cpp-include\",\"\\\"x.h\\\"\"]"]);
    state.rules[0].to = words("**");
    assert_eq!(edges(&state).len(), 3);
    state.excluded = words("bad/x.h");
    let evidence = state.judge().unwrap().evidence.into_values().next().unwrap();
    assert!(evidence.contains("possible owners: excluded_path 'bad/x.h', path 'b/x.h'"), "{evidence}");
}

#[test]
fn a_path_leaves_only_folders_that_are_there() {
    for (operand, target) in [
        ("./x.h", Some("public/x.h")),
        ("../x.h", Some("x.h")),
        (".././public/x.h", Some("public/x.h")),
        ("sub/../x.h", Some("public/x.h")),
        ("sub//y", Some("public/sub/y")),
        ("missing/../x.h", None),
        ("x.h/../x.h", None),
        ("../../x.h", None),
        ("x.h/", None),
        ("/x.h", None),
        ("C:/x.h", None),
        ("sub\\x.h", None),
    ] {
        let state = state(&format!("public/m.cc: #include \"{operand}\"\n public/x.h:\n public/sub/y:\n x.h:"), &[]);
        let paths = state.walk().unwrap().found.remove(0).reference.paths;
        assert_eq!(paths.first().map(String::as_str), target, "{operand}");
    }
}

fn causes(state: &State) -> Vec<String> {
    state.judge().unwrap().layer_errors.iter().map(|e| format!("{} {} {}", e.rule, e.path, e.cause)).collect()
}

#[test]
fn a_broken_file_is_an_error_for_the_rules_that_need_it() {
    // Nothing includes `a.h`, so only the rule that names it has to know what is in it.
    let mut state = state("a.h: /*\n entry.cc: #include \"middle\"\n middle:", &[]);
    state.rules.push(rule("target", "public/**", "a.h"));
    assert_eq!(causes(&state), ["target a.h cpp-unterminated-comment"]);
    // A bridge can lead anywhere, also one that the policy leaves out.
    state.files.insert("middle".into(), b"#include \"a.h\"".into());
    state.excluded = words("a.h");
    assert_eq!(causes(&state), ["boundary a.h cpp-unterminated-comment", "target a.h cpp-unterminated-comment"]);
    for (raw, cause) in [(&b"\xff"[..], "invalid-utf8"), (b"\0", "nul-byte"), (b"#include ", "invalid-operand")] {
        state.files.insert("a.h".into(), raw.into());
        assert_eq!(causes(&state)[0], format!("boundary a.h {cause}"));
    }
}

#[test]
fn a_file_that_is_no_clean_text_hides_no_include() {
    let mut state = state("bad/x.h:", &[]);
    let include = b"#include \"../bad/x.h\"".as_slice();
    for (first, cause) in [(&b"\0"[..], "nul-byte"), (b"// \xff\n", "invalid-utf8"), (b"// \x95\\\n", "invalid-utf8"), (b"#define X \x95\\\n", "invalid-utf8")] {
        state.files.insert("public/m.cc".into(), [first, include].concat());
        assert_eq!(edges(&state), ["public/m.cc > path bad/x.h"], "{first:?}");
        assert_eq!(causes(&state), [format!("boundary public/m.cc {cause}")]);
    }
}

#[test]
fn a_harmless_file_does_not_explain_an_include_that_a_link_may_take() {
    let quoted = ("public/m.cc: #include \"x.h\"\n ok/x.h:", "public/x.h", "public/m.cc > unresolved [\"cpp-include\",\"\\\"x.h\\\"\"]");
    let angle = ("public/m.cc: #include <x.h>\n ok/x.h:", "lnk", "public/m.cc > unresolved [\"cpp-include\",\"<x.h>\"]");
    let alone = ("public/m.cc: #include <x.h>\n bad/y.h:", "lnk", angle.2);
    for (files, link, edge) in [quoted, angle, alone] {
        for has_profile in [false, true] {
            let mut state = state(files, &if has_profile { vec![profile("p", "public/**", "|lnk ok|")] } else { vec![] });
            if !has_profile {
                state.cfg.include_roots = words("lnk ok");
            }
            state.links = words(link);
            assert_eq!(edges(&state), [edge], "{files} {has_profile}");
        }
    }
}

#[test]
fn a_link_in_a_folder_without_files_still_stands_in_the_way() {
    for (operand, link, is_hidden) in [
        ("<sdk/math/x.h>", "inc/sdk/math", true),
        ("\"sdk/math/x.h\"", "public/sdk/math", true),
        ("<sdk/math/x.h>", "inc/sdk/other", false),
        ("<sdk/math/x.h>", "far/sdk/math", false),
    ] {
        for has_profile in [false, true] {
            let profiles = if has_profile { vec![profile("p", "public/**", "|inc|")] } else { vec![] };
            let mut state = state(&format!("public/m.cc: #include {operand}\n inc/keep:"), &profiles);
            state.cfg.include_roots = words("inc");
            state.cfg.external_headers = words("sdk/**");
            state.links = words(link);
            assert_eq!(edges(&state).len(), usize::from(is_hidden), "{operand} {link} {has_profile}");
        }
    }
}

#[test]
fn a_header_is_not_external_where_a_folder_of_its_search_is_missing() {
    for (operand, roots, is_unknown) in [
        ("<sdk/x.h>", "inc gone", true),
        ("\"sdk/x.h\"", "inc gone", true),
        ("<other>", "inc gone", true),
        ("<sdk/x.h>", "inc", false),
        ("<own.h>", "gone inc", false),
        ("\"near.h\"", "gone inc", false),
        ("<vector>", "inc gone", false),
        // The policy says that the build writes it, and no file here has the name.
        ("<out/g.h>", "inc gone", false),
    ] {
        for has_profile in [false, true] {
            // No line of this file asks in the folders of the other profile.
            let profiles = if has_profile { vec![profile("p", "public/**", &format!("|{roots}|")), profile("q", "none/**", "|lost|")] } else { vec![] };
            let mut state = state(&format!("public/m.cc: #include {operand}\n public/near.h:\n inc/own.h:"), &profiles);
            state.cfg.include_roots = words(if has_profile { "inc" } else { roots });
            state.cfg.external_headers = words("sdk/**");
            state.cfg.generated_headers = words("out/g.h");
            assert_eq!(edges(&state).len(), usize::from(is_unknown), "{operand} {roots} {has_profile}");
        }
    }
}

#[test]
fn an_error_does_not_hide_a_finding() {
    let state = state("public/m.cc: #include \"../bad/x.h\";;/*\n bad/x.h:", &[]);
    assert_eq!((causes(&state).len(), edges(&state).len()), (1, 1));
}

#[test]
fn a_folder_or_header_that_is_missing_or_a_link_is_an_error() {
    let mut state = state("public/m.cc: #include \"dir/x.h\"\n bad/x.h:", &[]);
    state.cfg.include_roots = words("bad nowhere dir/inc");
    state.links = words("dir public/dir public/other.h far/else");
    let expected = [
        "boundary dir symlink",
        "boundary nowhere cpp-missing-root",
        "boundary public/dir symlink",
        "boundary public/other.h symlink",
    ];
    let mut found = causes(&state);
    found.sort();
    assert_eq!(found, expected);
}

#[test]
fn a_tracked_file_takes_a_generated_name_back() {
    for profiles in [&[][..], &[profile("ue", "public/**", "")]] {
        let mut state = state("public/Foo.h: #include \"Foo.generated.h\"", profiles);
        state.cfg.uht_generated_headers = true;
        state.rules[0].to_external = words("Foo.generated.h");
        assert_eq!(edges(&state), ["public/Foo.h > external Foo.generated.h"]);
        state.links = words("far/Foo.generated.h");
        assert_eq!(state.judge().unwrap().layer_errors.len(), 1);
        state.links.clear();
        state.files.insert("out/Foo.generated.h".into(), vec![]);
        state.excluded = words("out/Foo.generated.h");
        assert!(edges(&state)[0].contains("unresolved"));
    }
}

#[test]
fn include_next_does_not_find_a_file_that_the_search_has_passed() {
    let mut compat = profile("p", "compat/foo.h", "|compat");
    compat.entry_root = Some("compat".into());
    let mut state = state("compat/foo.h: #include_next <foo.h>\n compat/nested/foo.h:", &[compat]);
    state.cfg.include_roots = words("compat/nested");
    assert_eq!(lines(&state.walk().unwrap()), ["compat/foo.h[p 0] <foo.h>"]);
    state.files.insert("z/foo.h".into(), vec![]);
    assert!(lines(&state.walk().unwrap())[0].contains("? suffix evidence 'z/foo.h'"));
    // Below another folder nobody knows where the search stands.
    state.cfg.search[0].entry_root = None;
    assert!(lines(&state.walk().unwrap())[0].contains("? unknown include_next origin"));
}

#[test]
fn include_next_takes_neither_the_file_beside_it_nor_itself() {
    let mut search = profile("p", "one/a.h", "|one two");
    search.entry_root = Some("one".into());
    let files = "one/a.h: #include_next \"near.h\";;#include \"../far/b.h\"\n one/near.h:\n two/near.h:\n far/b.h: #include_next <b.h>";
    assert_eq!(lines(&state(files, &[search]).walk().unwrap()), ["one/a.h[p 0] two/near.h", "one/a.h[p 0] far/b.h", "far/b.h[p 0] <b.h>"]);
}

/// GCC 15.2 starts at the first folder again behind a header that lay beside its file. Clang 21.1 goes on behind the
/// folder of the first header, and without one it looks as for `#include`.
#[test]
fn include_next_in_a_header_beside_its_file_has_the_answers_of_both_compilers() {
    let all = "\n q/x.h:\n a/x.h:\n c/x.h:\n b/y.h:\n c/y.h:\n app/y.h:\n q/z.h:";
    let wrapped = "app/main.cc: #include <wrap.h>\n b/wrap.h: #include \"mid.h\"\n b/mid.h: #include_next";
    let outside = "app/main.cc: #include \"mid.h\"\n app/mid.h: #include_next";
    let far = "app/main.cc: #include <wrap.h>\n b/wrap.h: #include \"../far/mid.h\"\n far/mid.h: #include_next";
    let twice = "app/main.cc: #include \"k.h\"\n app/k.h: #include \"mid.h\"\n app/mid.h: #include_next";
    for (files, name, folders, gcc, clang) in [
        (wrapped, "<x.h>", "|a b c", "a/x.h", "c/x.h"),
        (wrapped, "<x.h>", "q|a b c", "q/x.h", "c/x.h"),
        (wrapped, "\"y.h\"", "|a b c", "b/y.h", "c/y.h"),
        (far, "<x.h>", "|a b c", "a/x.h", "c/x.h"),
        (outside, "<x.h>", "|a b c", "a/x.h", "a/x.h"),
        (outside, "<x.h>", "q|a b c", "q/x.h", "a/x.h"),
        (outside, "\"y.h\"", "|a b c", "b/y.h", "app/y.h"),
        (outside, "\"x.h\"", "q|a b c", "q/x.h", "q/x.h"),
        (twice, "<x.h>", "|a b c", "a/x.h", "a/x.h"),
    ] {
        let state = state(&format!("{files} {name}{all}"), &[profile("p", "app/main.cc", folders)]);
        let heard = state.walk().unwrap();
        let next = heard.found.iter().filter(|found| found.reference.source.ends_with("mid.h"));
        let paths: BTreeSet<_> = next.flat_map(|found| found.reference.paths.iter().map(String::as_str)).collect();
        assert_eq!(paths, BTreeSet::from([gcc, clang]), "{files} {name} {folders}");
    }
}

#[test]
fn the_file_of_one_compiler_does_not_excuse_that_of_the_other() {
    let files = "one.cc: #include <wrap.h>\n b/wrap.h: #include \"mid.h\"\n b/mid.h: #include_next <x.h>\n a/x.h:\n c/x.h:";
    let mut state = state(files, &[profile("p", "one.cc", "|a b c")]);
    for to in ["a/**", "c/**"] {
        state.rules = vec![rule("boundary", "b/mid.h", to)];
        assert_eq!(edges(&state), [format!("b/mid.h > path {}", to.replace("**", "x.h"))]);
    }
    state.rules = vec![rule("boundary", "b/mid.h", "b/**")];
    assert!(edges(&state).is_empty());
    // Clang finds nothing here and takes the header for one of the system.
    state.rules = vec![rule("boundary", "b/mid.h", "a/**")];
    state.files.remove("c/x.h");
    state.files.insert("c/keep".into(), vec![]);
    assert_eq!(edges(&state), ["b/mid.h > path a/x.h"]);
}

#[test]
fn a_header_that_finds_itself_goes_on_from_there() {
    let files = "one.cc: #include <h.h>\n b/h.h: #include \"near.h\"\n b/near.h: #include_next <near.h>\n c/near.h:";
    let heard = lines(&state(files, &[profile("p", "one.cc", "|b c")]).walk().unwrap());
    assert!(heard.contains(&"b/near.h[p -] b/near.h".into()) && heard.contains(&"b/near.h[p 0] c/near.h".into()), "{heard:?}");
}

#[test]
fn a_link_behind_the_first_hit_does_not_matter() {
    let mut state = state("public/m.cc: #include <x>;;#include \"y\"\n a/x:\n public/y:\n b/keep:", &[profile("p", "public/m.cc", "|a b")]);
    state.links = words("b/x b/y");
    assert!(causes(&state).is_empty(), "{:?}", causes(&state));
    // In front of it the compiler opens the link.
    state.cfg.search[0].include_roots = words("b a");
    assert_eq!(causes(&state), ["boundary b/x symlink"]);
}

#[test]
fn only_the_small_letter_stands_for_c() {
    // Only C++ has raw strings in every version, so the include stands inside a string there.
    let text = "auto s = R\"(;;#include \"x.h\";;)\";";
    let heard = lines(&state(&format!("public/a.c: {text}\n public/b.C: {text}\n public/x.h:"), &[]).walk().unwrap());
    assert!(heard.contains(&"public/a.c public/x.h".into()), "{heard:?}");
    assert!(!heard.iter().any(|line| line.starts_with("public/b.C")), "{heard:?}");
}

#[test]
fn a_file_with_a_standard_name_is_told_once() {
    let mut state = state("public/a.cc: #include <vector>;;#include \"vector\"\n z/vector:\n a/vector:", &[]);
    let notices = state.judge().unwrap().notices;
    assert!(notices.len() == 1 && notices[0].starts_with("cpp-std-shadow 'vector' also appears at 'a/vector', 'z/vector'."), "{notices:?}");
    state.cfg.include_roots = words("a");
    assert!(state.judge().unwrap().notices.is_empty());
}

#[test]
fn files_that_only_a_rule_names_are_read_too() {
    let files = "public/a.inl: #include \"../bad/x\"\n public/skip.h: #include \"../bad/x\"\n other.h: #include \"bad/x\"\n bad/x:\n .goodfence/a.h: /*";
    let mut state = state(files, &[]);
    state.excluded = words("public/skip.h other.h");
    let judged = state.judge().unwrap();
    assert_eq!(judged.layers.len(), 2);
    assert!(judged.layer_errors.is_empty());
    let count = &judged.counts["boundary"];
    assert_eq!((count.sources, count.references, count.unresolved), (2, 2, 0));
    assert_eq!(state.walk().unwrap().sources, ["public/a.inl", "public/skip.h", "bad/x"]);
    state.rules[0].except_from = words("**/skip.h");
    assert_eq!(edges(&state), ["public/a.inl > path bad/x"]);
    assert_eq!(state.walk().unwrap().sources, ["public/a.inl", "bad/x"]);
    state.files.insert("public/a.inl".into(), b"#include MACRO\nimport name;".into());
    let count = &state.judge().unwrap().counts["boundary"];
    assert_eq!((count.sources, count.references, count.unresolved), (1, 2, 2));
}

#[test]
fn the_closure_has_what_the_profiles_reach_and_refuses_a_broken_file() {
    let files = "main.cpp: #include <h.h>\n public/h.h: #include <p.h>\n desktop/p.h:\n bad/p.h:\n public/alone.h: #include <p.h>";
    let mut state = state(files, &[profile("desktop", "main.cpp", "|public desktop")]);
    let reached = words("main.cpp public/h.h desktop/p.h").into_iter().collect();
    assert_eq!(state.closure().unwrap(), reached);
    state.files.insert("desktop/p.h".into(), b"/*".into());
    assert!(state.closure().unwrap_err().to_string().contains("'desktop/p.h': cpp-unterminated-comment"));
    state.files.insert("desktop/p.h".into(), vec![]);
    state.cfg.search.push(profile("unused", "none", "||gone"));
    assert!(state.closure().unwrap_err().to_string().contains("'gone': cpp-missing-root"));
}

fn refusal(state: &State) -> String {
    state.judge().map(|out| out.layers.len()).unwrap_err().to_string()
}

#[test]
fn over_a_limit_the_check_refuses() {
    let folders: Vec<String> = (0..257).map(|i| format!("r{i}")).collect();
    let mut many = state("public/m.cc: #include <x>", &[]);
    many.files.extend(folders.iter().map(|folder| (format!("{folder}/x"), vec![])));
    many.cfg.include_roots = folders[..256].to_vec();
    assert_eq!(many.walk().unwrap().found[0].reference.paths.len(), 256);
    many.cfg.include_roots = folders;
    assert!(refusal(&many).contains("'public/m.cc': layer-candidate-cap"));

    let deep = state(&format!("public/m.cc: {}", "#if X;;".repeat(513)), &[]);
    assert!(refusal(&deep).contains("'public/m.cc': cpp-conditional-cap"));

    let profiles: Vec<_> = (0..256).map(|i| profile(&format!("p{i}"), "public/**", "")).collect();
    let mut wide = state("", &profiles);
    wide.files.extend((0..977).map(|i| (format!("public/{i}.h"), vec![])));
    assert!(refusal(&wide).contains("cpp-context-cap"));

    // 256 searches and the one without a profile find 257 files for the same line.
    let own = |i: usize| profile(&format!("p{i}"), "public/m.cc", &format!("|r{i}"));
    many.files.insert("other.cc".into(), b"#include \"public/m.cc\"".into());
    many.cfg = CppLayers { search: (0..256).map(own).collect(), ..CppLayers::default() };
    assert_eq!(many.judge().unwrap().counts["boundary"].owners.len(), 256);
    many.cfg.include_roots = words("r256");
    assert!(refusal(&many).contains("'public/m.cc': cpp-site-cap"));

    let mut long = state(&format!("main.cc: {}", "#embed M;;".repeat(3_907)), &profiles);
    long.cfg.search.iter_mut().for_each(|search| search.from = words("main.cc"));
    assert!(refusal(&long).contains("'main.cc': cpp-context-cap"));

    let mut probes = Probes { left: 1 };
    probes.charge("a.h").unwrap();
    assert!(probes.charge("a.h").unwrap_err().to_string().contains("'a.h': cpp-probe-cap"));
}

#[test]
fn includes_in_a_circle_end() {
    let files = "public/a.h: #include \"b.h\"\n public/b.h: #include \"a.h\"\n one.cc: #include <a.h>";
    let heard = state(files, &[profile("p", "one.cc", "|public"), profile("q", "public/*", "|public")]).walk().unwrap();
    assert_eq!(heard.sources, ["one.cc", "public/a.h", "public/b.h"]);
}

#[test]
fn cpp_module_declarations_and_standard_modules() {
    let files = "public/m.cppm: export module mymod;;;import std;;;import std.compat;\n public/p.cppm: export module mymod:part;\n public/i.cppm: module mymod:internal;\n bad/x.h:";
    let mut s = state(files, &[]);
    s.cfg.external_headers = words("std std.compat");
    assert_eq!(edges(&s), Vec::<String>::new());
    // Standard modules still match a rule that forbids them externally.
    s.rules[0].to_external = words("std");
    assert_eq!(edges(&s), ["public/m.cppm > external std"]);
    // Cheats beside it: forbidden include after a module decl, macro-computed decl, module impl unit, and user module import still block.
    for (body, expected) in [
        ("export module mymod;;#include \"../bad/x.h\"", "public/c.cppm > path bad/x.h"),
        ("export module MOD(1);", "public/c.cppm > unresolved [\"cpp-module-impl\",\"MOD(1)\"]"),
        ("module secret;", "public/c.cppm > unresolved [\"cpp-module-impl\",\"secret\"]"),
        ("import secret;", "public/c.cppm > unresolved [\"cpp-module-import\",\"secret\"]"),
        ("import std_evil;", "public/c.cppm > unresolved [\"cpp-module-import\",\"std_evil\"]"),
    ] {
        let s = state(&format!("public/c.cppm: {body}\n bad/x.h:"), &[]);
        assert_eq!(edges(&s), [expected], "{body}");
    }
}

#[test]
fn only_the_policy_makes_the_standard_module_external() {
    let unresolved = |name: &str| format!("public/b.cc > unresolved [\"cpp-module-import\",\"{name}\"]");
    let secret = "bad/secret.cppm: export module secret;";
    for (files, name) in [
        ("public/b.cc: import std;".into(), "std"),
        ("public/b.cc: import std.compat;".into(), "std.compat"),
        (format!("public/b.cc: #define std secret;;import std;\n{secret}"), "std"),
        (format!("public/b.cc: #include \"m.txt\";;import std;\npublic/m.txt: #define std secret\n{secret}"), "std"),
        ("public/b.cc: import std;\nbad/std.C++M: export module std;".into(), "std"),
        // A module of the project has its right name, whichever file declares it.
        (format!("public/b.cc: import secret;\n{secret}"), "secret"),
        ("public/b.cc: import my.mod:p;\npublic/p.cppm: export module my.mod:p;".into(), "my.mod:p"),
    ] {
        let mut s = state(&files, &[]);
        assert_eq!(edges(&s), [unresolved(name)], "{files}");
        s.excluded = s.files.keys().filter(|path| path.starts_with("bad/")).cloned().collect();
        s.cfg.search = vec![profile("p", "**/*.cc", "|public")];
        assert_eq!(edges(&s), [unresolved(name)], "with a profile: {files}");
    }
    // The name stands for itself alone, and for no module that this file implements or that a macro names.
    for (declared, line, is_known) in [
        ("std", "import std;", true),
        ("std std.compat", "export import std . compat;", true),
        ("std", "import std.compat;", false),
        ("std/**", "import std;", false),
        ("std", "import std.secret;", false),
        ("std", "import std:secret;", false),
        ("std", "import MOD(std);", false),
        ("std", "module std;", false),
        // The list is about headers, so another name in it lets no module pass.
        ("secret", "import secret;", false),
    ] {
        let mut s = state(&format!("public/b.cc: {line}"), &[]);
        s.cfg.external_headers = words(declared);
        assert_eq!(edges(&s).is_empty(), is_known, "{declared}: {line}");
    }
}

/// Clang 21.1.8 loads `secret` if a word behind the brackets is a macro for `; import secret`, or one inside them for
/// `]]; import secret; [[`. It also takes the names of the standard for macros.
#[test]
fn attributes_of_a_module_bring_in_no_other_one() {
    for (attributes, is_plain) in [
        ("", true),
        ("[[]]", true),
        ("<:<::>:>", true),
        ("[[]] [[ ]]", true),
        ("[[]] H", false),
        ("[[]] likely", false),
        ("<:<::>:> H", false),
        ("[<::>] H", false),
        ("[ [ ] ] H", false),
        ("[[deprecated]]", false),
        ("[[depre\\\ncated]]", false),
        ("[[deprecated(\"\")]]", false),
        ("[[gnu::X]]", false),
    ] {
        for line in ["import std ATTRIBUTES;", "export import std ATTRIBUTES;", "export module m ATTRIBUTES;", "module m:p ATTRIBUTES;"] {
            let mut s = state("public/b.cc:", &[]);
            s.files.insert("public/b.cc".into(), line.replace("ATTRIBUTES", attributes).into());
            s.cfg.external_headers = words("std");
            let found = edges(&s);
            assert!(found.is_empty() == is_plain && found.iter().all(|edge| edge.contains("> unresolved")), "{line} {attributes}: {found:?}");
        }
    }
}

#[test]
fn a_module_name_opens_no_other_file() {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    struct Counted<'a>(Tree<'a>, AtomicUsize);
    impl Read for Counted<'_> {
        fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
            self.1.fetch_add(paths.len(), Relaxed);
            self.0.read(paths)
        }
    }
    let mut s = state("public/b.cc: import std;;;import secret;\nout/a.cc: int a;\nout/secret.cppm: export module secret;", &[]);
    s.excluded = words("out/a.cc out/secret.cppm");
    let read = s.with(|ctx| {
        let read = Counted(Tree(&s.files), Default::default());
        scan_layers(&Ctx { read: &read, ..*ctx }, &s.cfg, &s.rules, &mut Heard::default()).unwrap();
        read.1.into_inner()
    });
    assert_eq!(read, 1);
}
