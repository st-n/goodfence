use super::*;
use crate::{authority::layers::Layers, resolvers::ctx::Listing};
use std::collections::BTreeMap as Map;

/// The files of a repository in memory. Asks for nothing else.
struct Files(Map<String, Vec<u8>>);

impl ctx::Read for Files {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        Ok(paths.iter().map(|path| self.0.get(*path).cloned()).collect())
    }
}

#[derive(Default)]
struct Repo {
    files: Map<String, Vec<u8>>,
    links: Vec<String>,
    settings: String,
    has_rule: bool,
}

/// What the resolver says: each import as `source operand -> owners`, then the errors as `path cause line`.
struct Told {
    imports: Vec<String>,
    errors: Vec<String>,
    out: Resolution,
}

const RULE: &str = "[[forbid]]\nid = 'gpu'\nlangs = ['wgsl']\nfrom = ['**']\nto = ['**']\nreason = 'x'\n";

impl Repo {
    fn new<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let files = files.into_iter().map(|(path, text)| (path.to_owned(), text.as_bytes().to_vec())).collect();
        Self { files, has_rule: true, ..Self::default() }
    }

    fn settings(mut self, text: &str) -> Self {
        self.settings = text.into();
        self
    }

    fn link(mut self, path: &str) -> Self {
        self.links.push(path.into());
        self
    }

    /// Resolves from `seeds`; the policy leaves out the other files.
    fn ask(&self, seeds: &[&str]) -> FenceResult<Told> {
        let rule = if self.has_rule { RULE } else { "" };
        let cfg: Layers = toml::from_str(&format!("{rule}{}", self.settings)).expect("settings");
        let files = self.files.keys().map(|path| (path, 0o100_644));
        let listing = Listing::new(files.chain(self.links.iter().map(|path| (path, 0o120_000))));
        let read = Files(self.files.clone());
        let facts: Vec<_> = seeds.iter().map(|path| facts(path)).collect();
        let ctx = Ctx { files: &facts, cfg: &cfg, listing: &listing, read: &read, includes: &|path| seeds.contains(&path), unity: None };
        let (mut out, mut refs) = (Resolution::default(), Vec::new());
        Native.layers(&ctx, &mut out, &mut refs)?;
        let imports = refs.iter().map(|r| {
            let externals = r.externals.iter().map(|name| format!("<{name}>"));
            let owners = r.paths.iter().cloned().chain(externals).chain(r.unknown.then(|| "?".into()));
            format!("{} {} -> {}", r.source, r.operand, owners.collect::<Vec<_>>().join(" "))
        });
        let imports = imports.collect();
        let line = |line: Option<u32>| line.map_or("-".into(), |line| line.to_string());
        let errors = out.layer_errors.iter().map(|e| format!("{} {} {}", e.path, e.cause, line(e.line))).collect();
        Ok(Told { imports, errors, out })
    }

    fn imports(&self, seed: &str) -> Vec<String> {
        let told = self.ask(&[seed]).expect("an answer");
        assert_eq!(told.errors, [""; 0]);
        told.imports
    }

    fn errors(&self, seed: &str) -> Vec<String> {
        self.ask(&[seed]).expect("an answer").errors
    }

    fn errors_without_rule(&self, seed: &str) -> Vec<String> {
        let told = Self { files: self.files.clone(), ..Self::default() }.ask(&[seed]).expect("an answer");
        assert!(told.out.layer_errors.iter().all(|error| error.rule.is_empty()));
        told.errors
    }

    fn refusal(&self, seed: &str) -> String {
        let refusal = self.ask(&[seed]).err().expect("a refusal").to_string();
        refusal.strip_prefix("goodfence-baseline-invalid: ").expect("the rule of a refusal").into()
    }
}

fn facts(path: &str) -> crate::facts_types::FileFacts {
    use crate::facts_types::{FileFacts, FileRole, TestIntegrityFacts};
    FileFacts {
        raw_path: path.into(),
        content_sha256: String::new(),
        dialect: LangDialect::Wgsl,
        role: FileRole::Production,
        decode_mode: String::new(),
        line_count: 0,
        token_count: 0,
        bodies: vec![],
        imports: vec![],
        directives: vec![],
        errors: vec![],
        ignores: Default::default(),
        reach: Default::default(),
        names: Default::default(),
        test_integrity: TestIntegrityFacts::default(),
    }
}

/// The owners alone, in the order of the imports.
fn owners(imports: &[String]) -> Vec<&str> {
    imports.iter().map(|line| line.split_once(" -> ").expect("an arrow").1).collect()
}

#[test]
fn a_path_names_the_module_and_the_item_above() {
    let repo = Repo::new([
        ("main.wesl", "import package::math::x;\nfn f() { oil::pkg::x(); }"),
        ("math.wesl", "fn x() {}"),
        ("math/x.wgsl", ""),
        ("math/x.wesl", ""),
        ("left_out.wgsl", "#define_import_path oil::pkg"),
    ]);
    let told = repo.ask(&["main.wesl"]).unwrap();
    assert_eq!(owners(&told.imports), ["math.wesl math/x.wesl", "left_out.wgsl"]);
    let graph = &told.out.packages["wgsl:workspace"];
    assert_eq!(graph.unresolved, 0);
    let edges: Vec<_> = graph.edges.iter().map(|((_, to), site)| (to.as_str(), site.1)).collect();
    assert_eq!(edges, [("left_out.wgsl", 2), ("math.wesl", 1), ("math/x.wesl", 1)]);
}

#[test]
fn packages_have_roots_and_the_longest_root_owns_a_file() {
    let main = "import package::root;\nimport self::child;\nimport super::b;\nimport super::super::root;
import super::super::super::root;\nimport engine::entry;\nimport utils::tools::*;\nimport package::mixed;";
    let repo = Repo::new([
        ("src/sub/lib/a.WESL", main),
        ("src/sub/package.wesl", "fn root() {}"),
        ("src/sub/package.wgsl", "fn root() {}"),
        ("src/package.wesl", "fn root() {}"),
        ("src/sub/lib/a/child.wesl", ""),
        ("src/sub/lib/b.wgsl", ""),
        ("src/sub/mixed.WGSL", ""),
        ("engine/package.wgsl", "const entry = 1;"),
        ("src/sub/tools.wesl", ""),
    ]);
    let repo = repo.settings(
        "[wgsl]\npackage_root = 'src'\npackage = [{name = 'utils', root = 'src/sub'}, {name = 'engine', root = 'engine'}]",
    );
    assert_eq!(
        owners(&repo.imports("src/sub/lib/a.WESL")),
        [
            "src/sub/package.wesl",
            "src/sub/lib/a/child.wesl",
            "src/sub/lib/b.wgsl",
            "src/sub/package.wesl",
            "?",
            "engine/package.wgsl",
            "src/sub/tools.wesl",
            "src/sub/mixed.WGSL",
        ]
    );
}

#[test]
fn a_name_that_starts_like_a_root_is_outside_of_it() {
    let files = [("ab/main.wesl", "import package::x; import super::x;"), ("x.wesl", ""), ("ab/x.wesl", ""), ("a/x.wesl", "")];
    let repo = Repo::new(files).settings("[wgsl]\npackage = [{name = 'pkg', root = 'a'}]");
    assert_eq!(owners(&repo.imports("ab/main.wesl")), ["x.wesl", "ab/x.wesl"]);
    let repo = Repo::new(files).settings("[wgsl]\npackage_root = 'a'");
    assert_eq!(owners(&repo.imports("ab/main.wesl")), ["?", "?"]);
}

#[test]
fn a_suffix_in_capitals_hides_no_other_file() {
    let repo = Repo::new([("main.wesl", "import package::m;"), ("m.wgsl", ""), ("m.wesl", "")]);
    assert_eq!(owners(&repo.imports("main.wesl")), ["m.wesl"]);
    let repo = Repo::new([("main.wesl", "import package::m;"), ("m.wgsl", ""), ("m.WESL", "")]);
    assert_eq!(owners(&repo.imports("main.wesl")), ["m.WESL m.wgsl"]);
    let repo = Repo::new([("main.wesl", "import package::m;"), ("m.wgsl", "")]).link("m.WESL");
    assert_eq!(repo.errors("main.wesl"), ["m.WESL symlink -"]);
}

#[test]
fn a_reexport_names_the_facade_and_its_imports_are_followed() {
    let repo = Repo::new([
        ("main.wesl", "import package::api::{shown, original, hidden, direct};"),
        ("api.wesl", "public import package::impl::{original as shown, direct};\nprivate import package::impl::hidden;"),
        ("impl.wesl", "import package::api; fn original() {} fn hidden() {} fn direct() {}"),
        ("unused.wgsl", "import absent::thing;"),
    ]);
    let imports = repo.imports("main.wesl");
    assert_eq!(owners(&imports[..4]), ["api.wesl", "?", "?", "api.wesl"]);
    let sources: Vec<_> = imports[4..].iter().map(|line| line.split(' ').next().unwrap()).collect();
    assert_eq!(sources, ["api.wesl", "api.wesl", "api.wesl", "impl.wesl"]);
    assert_eq!(owners(&imports[4..]), ["impl.wesl", "impl.wesl", "impl.wesl", "api.wesl"]);
}

#[test]
fn a_conditional_cyclic_or_open_reexport_stays_uncertain() {
    let repo = Repo::new([
        ("main.wesl", "import package::{a::x, b::x, c::x};"),
        ("a.wesl", "@if(flag) fn x() {}"),
        ("a/x.wgsl", ""),
        ("b.wesl", "@if(flag) public import package::a::x;"),
        ("c.wesl", "public import package::a::*;"),
    ]);
    assert_eq!(owners(&repo.imports("main.wesl"))[..3], ["a.wesl a/x.wgsl ?", "b.wesl ?", "c.wesl ?"]);

    let repo = Repo::new([
        ("main.wesl", "public import package::api as lib;\nfn f() { lib::ok(); lib::looped(); }"),
        ("api.wesl", "public import package::middle::{original as ok, circular as looped};"),
        ("middle.wesl", "public import package::impl::f as original;\npublic import package::api::looped as circular;"),
        ("impl.wesl", "fn f() {}"),
    ]);
    assert_eq!(
        owners(&repo.imports("main.wesl")),
        ["api.wesl", "api.wesl", "api.wesl ?", "middle.wesl", "middle.wesl ?", "impl.wesl", "api.wesl ?"]
    );
}

#[test]
fn a_long_chain_of_reexports_needs_no_deep_stack() {
    let mut files: Vec<_> = (0..20_000)
        .map(|i| (format!("m{i}.wesl"), format!("public import package::m{}::x;", i + 1)))
        .collect();
    files.push(("main.wesl".into(), "import package::m0::x;".into()));
    files.push(("m20000.wesl".into(), "fn x() {}".into()));
    let imports = Repo::new(files.iter().map(|(path, text)| (path.as_str(), text.as_str()))).imports("main.wesl");
    assert_eq!(imports.len(), 20_001);
    assert!(!imports.iter().any(|line| line.ends_with('?')));
}

#[test]
fn an_alias_hides_the_plain_name_unless_it_is_conditional() {
    let main = "import package::first as x;\n@if(a) import package::second as y;\n@if(b) import package::third as y;
import package::fourth;\nfn f() { x::v(); y::v(); fourth::v(); ext::v(); missing::v(); }";
    let item = "fn v() {}";
    let repo = Repo::new([
        ("main.wesl", main),
        ("first.wesl", item),
        ("second.wesl", item),
        ("third.wesl", item),
        ("fourth.wesl", item),
    ]);
    let repo = repo.settings("[wgsl]\nexternal_packages = ['x', 'y', 'ext']");
    assert_eq!(
        owners(&repo.imports("main.wesl"))[4..],
        ["first.wesl", "second.wesl third.wesl <y>", "fourth.wesl", "<ext>", "<missing> ?"]
    );
}

#[test]
fn a_use_through_an_alias_asks_the_providers_and_the_import_does_not() {
    let repo = Repo::new([
        ("main.wesl", "import foo::bar as q;\nfn f() { q::x(); }"),
        ("lib.wgsl", "#define_import_path foo::bar"),
    ]);
    assert_eq!(owners(&repo.imports("main.wesl")), ["<foo> ?", "lib.wgsl"]);
}

#[test]
fn the_longest_whole_provider_wins() {
    let main = "#import my::third_module::item\n#import my::third_module as tm;\n#import my::third
fn f() { my::third_module::item(); my::third_module_ex::other(); tm::x(); my_extra::value(); }";
    let repo = Repo::new([
        ("main.wgsl", main),
        ("a.wgsl", "#define_import_path my"),
        ("b.wgsl", "#define_import_path my::third"),
        ("c.wgsl", "#define_import_path my::third_module"),
    ]);
    assert_eq!(
        owners(&repo.imports("main.wgsl")),
        ["c.wgsl", "c.wgsl", "b.wgsl", "c.wgsl", "a.wgsl", "c.wgsl", "<my_extra> ?"]
    );
}

#[test]
fn a_provider_and_a_package_of_one_name_are_both_possible() {
    let repo = Repo::new([
        ("main.wesl", "#import p::x\n#import ext::a\n#import other\nfn f(){ p::x(); ext::call(); }"),
        ("lib/x.wesl", ""),
        ("p.wgsl", "#define_import_path p"),
        ("external.wgsl", "#define_import_path ext"),
    ]);
    let repo = repo.settings("[wgsl]\nexternal_packages = ['ext']\npackage = [{name = 'p', root = 'lib'}]");
    assert_eq!(
        owners(&repo.imports("main.wesl")),
        ["lib/x.wesl p.wgsl", "external.wgsl", "<other> ?", "lib/x.wesl p.wgsl", "external.wgsl"]
    );
}

#[test]
fn a_conditional_provider_leaves_the_owner_open() {
    let repo = Repo::new([
        ("main.wesl", "#ifdef A\n#import pkg as m\n#endif\nfn f(){ m::item(); pkg::item(); }"),
        ("provider.wgsl", "#ifdef A\n#define_import_path pkg\n#endif"),
    ]);
    let repo = repo.settings("[wgsl]\nexternal_packages = ['m']");
    assert_eq!(owners(&repo.imports("main.wesl")), ["provider.wgsl ?", "provider.wgsl <m> ?", "provider.wgsl ?"]);
}

#[test]
fn two_providers_of_one_name_are_both_possible_and_a_fault() {
    let repo = Repo::new([
        ("main.wesl", "#import pkg::mod::x\nimport package::secret;"),
        ("hidden.wgsl", "#define_import_path pkg::mod"),
        ("another.wesl", "#ifdef X\n#define_import_path pkg::mod\n#endif"),
        ("secret.wesl", ""),
    ]);
    let told = repo.ask(&["main.wesl"]).unwrap();
    assert_eq!(told.errors, ["hidden.wgsl conflicting-oil-provider -"]);
    assert_eq!(owners(&told.imports), ["another.wesl hidden.wgsl ?", "secret.wesl"]);
}

#[test]
fn a_quoted_file_is_found_from_the_folder_of_its_importer() {
    let main = "#import \"../lib.wgsl\" as L\n#import \"./noise.wgsl\"::{x, y as z};\n#import \"missing.wgsl\"
#import \"../../notes.txt\"\nfn f() { L::call(); }";
    let repo = Repo::new([
        ("src/effect/main.wgsl", main),
        ("src/lib.wgsl", ""),
        ("src/effect/noise.wgsl", ""),
        ("lib.wgsl", ""),
        ("notes.txt", "import a::b;"),
    ]);
    assert_eq!(
        owners(&repo.imports("src/effect/main.wgsl")),
        ["src/lib.wgsl", "src/effect/noise.wgsl", "src/effect/noise.wgsl", "?", "notes.txt", "src/lib.wgsl"]
    );
}

#[test]
fn an_unsafe_quoted_path_hides_no_other_import() {
    for (operand, error) in [
        ("../outside.wgsl", "../outside.wgsl unsafe-path -"),
        ("/tmp/a", "/tmp/a unsafe-path -"),
        ("C:/x", "C:/x unsafe-path -"),
        ("a\\b", "a\\b unsafe-path -"),
        (".git/x", ".git/x unsafe-path -"),
        ("link/../a.wgsl", "link symlink -"),
    ] {
        let main = format!("import package::a;\n#import \"{operand}\"\n#import \"{operand}\"\nimport package::b;");
        let files = [("main.wesl", main.as_str()), ("a.wgsl", ""), ("b.wgsl", "import package::a;")];
        let told = Repo::new(files).link("link").ask(&["main.wesl"]).unwrap();
        assert_eq!(told.errors, [error]);
        assert_eq!(owners(&told.imports), ["a.wgsl", "?", "?", "b.wgsl", "a.wgsl"], "{operand}");
        let details: Vec<_> = told.out.layer_errors.iter().map(|e| e.detail.as_str()).collect();
        assert_eq!(details, ["import in main.wesl, line 2"]);
    }
}

#[test]
fn a_link_behind_a_reexport_leaves_its_facade_uncertain_for_every_import() {
    let mut files: Vec<_> = (0..1000).map(|i| (format!("m{i}.wesl"), format!("public import package::m{}::x;", i + 1))).collect();
    files.push(("main.wesl".into(), "import package::m0::x;\n".repeat(400) + "import package::m1001;"));
    files.push(("m1001.wesl".into(), String::new()));
    let repo = Repo::new(files.iter().map(|(path, text)| (path.as_str(), text.as_str()))).link("m1000.wesl");
    let told = repo.ask(&["main.wesl"]).unwrap();
    assert_eq!(told.errors, ["m1000.wesl symlink -"]);
    assert_eq!(owners(&told.imports[..401])[398..], ["m0.wesl ?", "m0.wesl ?", "m1001.wesl"]);
}

#[test]
fn a_file_without_tokens_is_told_to_the_rule_and_ends_the_search_when_reached() {
    let mut repo = Repo::new([("main.wesl", "import package::bad;"), ("bad.wgsl", "/* open")]);
    assert_eq!(repo.errors("main.wesl"), ["bad.wgsl engine-syntax -", "bad.wgsl missing-wgsl-facts -"]);
    assert_eq!(repo.errors_without_rule("main.wesl"), ["bad.wgsl engine-syntax -"]);
    repo.files.insert("main.wesl".into(), b"".to_vec());
    assert_eq!(repo.errors("main.wesl"), ["bad.wgsl engine-syntax -"]);
    assert_eq!(repo.errors_without_rule("main.wesl"), Vec::<String>::new());
}

/// Such a file can be no shader at all. It is told also where nobody asks for imports, and only a rule gives it a name.
#[test]
fn a_file_that_is_no_text_ends_no_run() {
    let mut repo = Repo::new([("main.wesl", "fn f() {}"), ("bad.wgsl", "\0")]);
    for named in [true, false] {
        repo.has_rule = named;
        let told = repo.ask(&["main.wesl", "bad.wgsl"]).unwrap();
        assert_eq!(told.errors, ["bad.wgsl nul-byte -"]);
        assert_eq!(told.out.layer_errors.iter().all(|error| error.rule.is_empty()), !named);
    }
}

/// An import of it stays an open question for a rule: the file can hide what it imports.
#[test]
fn an_import_of_a_file_that_is_no_text_ends_no_run() {
    for bad in ["\0", "import package::secret;\0"] {
        let mut repo = Repo::new([("main.wesl", "import package::bad;"), ("bad.wgsl", bad), ("secret.wesl", "")]);
        for named in [true, false] {
            repo.has_rule = named;
            let open = ["bad.wgsl missing-wgsl-facts -", "bad.wgsl nul-byte -"];
            assert_eq!(repo.ask(&["main.wesl"]).unwrap().errors, open[usize::from(!named)..]);
        }
    }
}

#[test]
fn a_file_without_tokens_hides_no_import_of_another_file() {
    let main = "import package::bad;\nimport package::secret;";
    let repo = Repo::new([("main.wesl", main), ("bad.wgsl", "/* open"), ("other.wesl", "import package::secret;"), ("secret.wesl", "")]);
    let told = repo.ask(&["bad.wgsl", "main.wesl", "other.wesl"]).unwrap();
    assert_eq!(told.errors, ["bad.wgsl engine-syntax -", "bad.wgsl missing-wgsl-facts -"]);
    assert_eq!(owners(&told.imports), ["bad.wgsl", "secret.wesl", "secret.wesl"]);
}

#[test]
fn a_file_that_is_no_text_is_told_once() {
    let mut repo = Repo::new([]);
    repo.files.insert("bad.wgsl".into(), vec![0xff]);
    assert_eq!(repo.errors("bad.wgsl"), ["bad.wgsl invalid-utf8 -"]);
    repo.files.insert("bad.wgsl".into(), b"x\0".to_vec());
    assert_eq!(repo.errors("bad.wgsl"), ["bad.wgsl nul-byte -"]);
}

#[test]
fn a_mistake_in_an_import_hides_no_other_import() {
    for main in [
        "import package::a;\nimport b::;\nimport package::secret;",
        "import package::a; import b::; import package::secret;",
        "import package::a;\nimport b::import package::secret;",
        "import package::a;\n#endif\n#import \"secret.wgsl\"",
        "import package::a;\nfn f() { b::(); package::secret::x(); }",
        "import package::a;\n@if() fn f() {} fn g() { package::secret::x(); }",
    ] {
        let repo = Repo::new([("main.wesl", main), ("a.wgsl", ""), ("secret.wgsl", "fn x() {}")]);
        let told = repo.ask(&["main.wesl"]).unwrap();
        assert_eq!(told.errors.len(), 1, "{main}: {:?}", told.errors);
        assert_eq!(owners(&told.imports), ["a.wgsl", "secret.wgsl"], "{main}");
        assert_eq!(repo.errors_without_rule("main.wesl"), told.errors, "{main}");
    }
}

#[test]
fn an_import_in_the_wrong_place_counts_and_its_place_is_told() {
    for (main, error) in [
        ("const x = 1\nimport package::secret::x;\nimport package::a;", "main.wesl invalid-wesl-import 2"),
        ("import b::;\nfn f() {\nimport package::secret::x;", "main.wesl invalid-import-item 1"),
        ("import b::;\nconst x = 1\nimport package::secret::x;", "main.wesl invalid-import-item 1"),
        ("fn f() {\nimport package::secret::x;", "main.wesl invalid-wesl-import 2"),
        ("fn f() { import package::{\nsecret::x,\n}; }", "main.wesl invalid-wesl-import 1"),
    ] {
        let repo = Repo::new([("main.wesl", main), ("a.wgsl", ""), ("secret.wgsl", "fn x() {}")]);
        let told = repo.ask(&["main.wesl"]).unwrap();
        assert_eq!(told.errors, [error], "{main}");
        let expected: &[_] = if main.ends_with("package::a;") { &["secret.wgsl", "a.wgsl"] } else { &["secret.wgsl"] };
        assert_eq!(owners(&told.imports), expected, "{main}");
    }
    // The name may belong to a statement that no build has, so it does not hide the package `ext`.
    let repo = Repo::new([("main.wesl", "fn f() { import package::a as ext; ext::x(); }"), ("a.wgsl", "fn x() {}")]);
    assert_eq!(owners(&repo.ask(&["main.wesl"]).unwrap().imports), ["a.wgsl", "a.wgsl <ext> ?"]);
    let long = format!("fn f() {{ import x::{}; }}", "a".repeat(8192));
    assert_eq!(Repo::new([("a.wgsl", long.as_str())]).refusal("a.wgsl"), "'a.wgsl': layer-operand-cap");
}

#[test]
fn a_limit_behind_a_mistake_still_ends_the_run() {
    let main = format!("import b::;\nimport x::{};", "a".repeat(8192));
    assert_eq!(Repo::new([("a.wgsl", main.as_str())]).refusal("a.wgsl"), "'a.wgsl': layer-operand-cap");
}

#[test]
fn a_limit_ends_the_run_also_with_a_rule() {
    let groups = |n: usize| format!("#import {}b{}", "a::{".repeat(n), "}".repeat(n));
    assert_eq!(Repo::new([("a.wgsl", groups(64).as_str())]).imports("a.wgsl").len(), 1);
    let refusal = Repo::new([("a.wgsl", groups(65).as_str())]).refusal("a.wgsl");
    assert_eq!(refusal, "'a.wgsl': engine-syntax (import group depth exceeded)");
    let long = format!("import x::{};", "a".repeat(8192));
    assert_eq!(Repo::new([("a.wgsl", long.as_str())]).refusal("a.wgsl"), "'a.wgsl': layer-operand-cap");

    let many = |n: usize| {
        let mut files: Vec<_> = (0..n).map(|i| (format!("m{i}.wesl"), "fn f() {}".to_owned())).collect();
        let imports: String = (0..n).map(|i| format!("import package::m{i} as M;\n")).collect();
        files.push(("main.wesl".into(), imports + "fn f() { M::f(); }"));
        Repo::new(files.iter().map(|(path, text)| (path.as_str(), text.as_str())))
    };
    let imports = many(256).imports("main.wesl");
    assert_eq!(owners(&imports)[256].split(' ').count(), 256);
    assert_eq!(many(257).refusal("main.wesl"), "'main.wesl': layer-candidate-cap (import in main.wesl, line 258)");
}

#[test]
fn a_file_with_many_mistakes_is_refused() {
    let mistakes = |n: usize| "}\n".repeat(n) + "import package::a;";
    let repo = Repo::new([("main.wesl", mistakes(64).as_str()), ("a.wesl", "")]);
    assert_eq!(owners(&repo.ask(&["main.wesl"]).unwrap().imports), ["a.wesl"]);
    assert_eq!(Repo::new([("main.wesl", mistakes(65).as_str())]).refusal("main.wesl"), "'main.wesl': wgsl-mistake-cap");
}

#[test]
fn each_missing_folder_of_the_settings_is_told_and_hides_no_import() {
    let repo = Repo::new([("a.wgsl", "import package::b;\n#import \"secret.wgsl\""), ("secret.wgsl", "")]);
    let repo = repo.settings("[wgsl]\npackage_root = 'src'\npackage = [{name = 'p', root = 'lib'}]");
    let told = repo.ask(&["a.wgsl"]).unwrap();
    assert_eq!(told.errors, ["lib engine-missing-root -", "src engine-missing-root -"]);
    assert_eq!(owners(&told.imports), ["?", "secret.wgsl"]);
}

#[test]
fn a_lone_name_after_import_is_none() {
    let repo = Repo::new([("main.wesl", "import { a, b }; import single;\nfn f() { a::x(); }"), ("a.wesl", "")]);
    assert_eq!(repo.imports("main.wesl"), ["main.wesl a::x -> <a> ?"]);
}

#[test]
fn a_new_name_for_a_package_does_not_hide_the_package() {
    let repo = Repo::new([("main.wesl", "import bad as good;\nfn f() { good::x(); }")]);
    let repo = repo.settings("[wgsl]\nexternal_packages = ['bad', 'good']");
    assert_eq!(repo.imports("main.wesl"), ["main.wesl good::x -> <bad>"]);
    // Nothing judges the package behind `y`, so whoever takes `y` from here has an unknown owner.
    let repo = Repo::new([("main.wesl", "import package::api::y;"), ("api.wesl", "public import bad as y;")]);
    assert_eq!(owners(&repo.imports("main.wesl")), ["?"]);
}

#[test]
fn places_count_characters_and_lines_of_the_text() {
    let repo = Repo::new([("main.wesl", "\u{feff}/* é */\r\nimport package::a;\r@if(x) import package::a;"), ("a.wgsl", "")]);
    let read = Files(repo.files.clone());
    let listing = Listing::new(repo.files.keys().map(|path| (path, 0o100_644)));
    let (cfg, facts) = (Layers::default(), [facts("main.wesl")]);
    let ctx = Ctx { files: &facts, cfg: &cfg, listing: &listing, read: &read, includes: &|path| path == "main.wesl", unity: None };
    let mut refs = Vec::new();
    Native.layers(&ctx, &mut Resolution::default(), &mut refs).unwrap();
    let sites: Vec<_> = refs.into_iter().map(|r| r.site).collect();
    let site = |line, offset, condition: &str| (line, offset, "wesl-import".to_owned(), condition.to_owned());
    assert_eq!(sites, [site(2, 24, ""), site(3, 50, "conditional")]);
}
