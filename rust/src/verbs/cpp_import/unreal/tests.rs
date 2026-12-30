use super::{build_file::BuildFile, drift::differences, *};
use crate::{
    authority::{Config, FILES},
    graph::Package,
    resolvers::{
        Resolution,
        cpp::Native,
        ctx::{Language, Listing, Read},
    },
    verbs::cpp_import::tables,
};
use std::path::PathBuf;

/// The files of a repository, by path.
#[derive(Clone, Default)]
struct Project {
    files: BTreeMap<String, Vec<u8>>,
    links: Vec<String>,
    config: String,
}

impl Read for Project {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        Ok(paths.iter().map(|path| self.files.get(*path).cloned()).collect())
    }
}

/// A build file that names these modules.
fn build(modules: &[&str]) -> String {
    format!("public class M : ModuleRules {{ public M(ReadOnlyTargetRules T) : base(T) {{ PublicDependencyModuleNames.AddRange(new string[] {modules:?}); }} }}")
        .replace(['[', ']'], "")
        .replace("string \"", "string[] { \"")
        .replace("\");", "\" });")
}

impl Project {
    /// Modules by their folder below `Source` of `owner`, with their type. Each has an unreadable build file and one source.
    fn new(modules: &[(&str, &str)]) -> Self {
        Self::default().with(&"", modules)
    }

    fn with(mut self, owner: &dyn AsRef<str>, modules: &[(&str, &str)]) -> Self {
        let owner = owner.as_ref();
        let name = |dir: &str| dir.rsplit('/').next().unwrap().to_owned();
        let rows: Vec<_> = modules.iter().filter(|(_, role)| !role.is_empty()).map(|(dir, role)| serde_json::json!({"Name": name(dir), "Type": role})).collect();
        let (folder, descriptor) = if owner.is_empty() { (String::new(), "Game.uproject".into()) } else { (format!("{owner}/"), format!("{}.uplugin", name(owner))) };
        self.put(&format!("{folder}{descriptor}"), serde_json::json!({"Modules": rows}).to_string());
        for (dir, _) in modules {
            self.put(&format!("{folder}Source/{dir}/{}.Build.cs", name(dir)), b"\xff unchecked C#");
            self.put(&format!("{folder}Source/{dir}/file.cpp"), "");
        }
        self
    }

    fn put(&mut self, path: &str, text: impl AsRef<[u8]>) {
        self.files.insert(path.into(), text.as_ref().into());
    }

    fn session(&self) -> Session {
        let config = Config::parse(&[(FILES[0].to_owned(), format!("languages = [\"cpp\"]\n{}", self.config).into())].into()).unwrap();
        let mut listing = Listing::new(self.files.keys().zip(std::iter::repeat(0o100_644)));
        listing.blocked.extend(self.links.iter().map(|path| (path.clone(), "symlink".into())));
        Session::in_memory(PathBuf::from("/repo"), config, listing, Box::new(self.clone()))
    }

    fn propose(&self) -> FenceResult<Proposal> {
        propose(&self.session(), None)
    }

    fn complete(&self) -> Proposal {
        let proposal = self.propose().unwrap();
        assert_eq!(proposal.exit_code, 0, "{:?}", proposal.notes);
        proposal
    }

    fn manual(&self) -> Vec<String> {
        let proposal = self.propose().unwrap();
        assert_eq!((proposal.exit_code, proposal.rules.len()), (i32::from(!proposal.notes.manual.is_empty()), 0));
        proposal.notes.manual.into_keys().collect()
    }

    /// The drift of the policy `tables`.
    fn drift(&self, tables: &str) -> Vec<&'static str> {
        let text = format!("languages = [\"cpp\"]\n{tables}");
        let config = Config::parse(&[(FILES[0].to_owned(), text.clone().into())].into()).unwrap();
        differences(&self.session(), &config, &text, &self.propose().unwrap()).into_iter().collect()
    }

    /// What the check says with the proposed policy: `rule source > kind target`, the rule without its digest.
    fn check(&self) -> Vec<String> {
        self.check_with(&self.complete().tables())
    }

    fn check_with(&self, tables: &str) -> Vec<String> {
        let session = Self { config: tables.into(), ..self.clone() }.session();
        let includes = |path: &str| session.config.includes(path);
        let ctx = Ctx { files: &[], cfg: session.config.layers(), listing: &session.listing, read: &*session.read, includes: &includes, unity: None };
        let mut out = Resolution::default();
        Native.layers(&ctx, &mut out, &mut vec![]).unwrap();
        let rule = |id: &str| id.rsplitn(3, '-').last().unwrap().to_owned();
        out.layers.keys().map(|key| format!("{} {} > {} {}", rule(&key.rule), key.source, key.kind, key.target)).collect()
    }
}

fn kinds(proposal: &Proposal, kind: &str) -> Vec<String> {
    proposal.notes.reports.iter().filter(|row| row[0] == kind).map(|row| row[1..].join(" ")).collect()
}

fn audit(proposal: &Proposal, kind: &str) -> u32 {
    proposal.audits.get(kind).copied().unwrap_or_default()
}

const ROLES: [(&str, &str); 14] = [
    ("Runtime", "S"), ("RuntimeNoCommandlet", "S"), ("RuntimeAndProgram", "S"), ("CookedOnly", "K"), ("ServerOnly", "V"),
    ("ClientOnly", "C"), ("ClientOnlyNoCommandlet", "C"), ("Program", "P"), ("Editor", "E"), ("EditorNoCommandlet", "E"),
    ("EditorAndProgram", "E"), ("UncookedOnly", "E"), ("Developer", "E"), ("DeveloperTool", "E"),
];

#[test]
fn each_type_of_module_may_use_what_is_always_there() {
    let proposal = Project::new(&ROLES.map(|(role, _)| (role, role))).complete();
    let allowed = |from: &str, to: &str| match from {
        "S" => to == "S",
        "K" => "SK".contains(to),
        "V" => "SKV".contains(to),
        "C" => "SKC".contains(to),
        _ => true,
    };
    let mut forbidden = BTreeSet::new();
    for rule in proposal.rules.iter().filter(|rule| rule.to_external.is_empty()) {
        forbidden.extend(rule.from.iter().flat_map(|from| rule.to.iter().map(move |to| (from.clone(), to.clone()))));
    }
    for ((from, a), (to, b)) in ROLES.iter().flat_map(|a| ROLES.iter().map(move |b| (*a, *b))) {
        let pair = (format!("Source/{from}/**"), format!("Source/{to}/**"));
        assert_eq!(forbidden.contains(&pair), !allowed(a, b), "{from} -> {to}");
    }
    let sdk = proposal.rules.iter().find(|rule| !rule.to_external.is_empty()).unwrap();
    assert_eq!((sdk.to_external.join(" "), sdk.from.len()), ("KismetCompiler/** UnrealEd/**".into(), 7));
    assert!(proposal.rules.iter().all(|rule| rule.langs == ["cpp"] && !rule.waivable && rule.except_from.is_empty()));
}

#[test]
fn a_new_plugin_or_folder_is_drift_and_a_new_file_is_none() {
    let mut project = Project::new(&[("Game", "Runtime")]);
    let tables = project.complete().tables();
    assert!(project.drift(&tables).is_empty());
    project.put("Source/Game/new.cpp", "");
    assert!(project.drift(&tables).is_empty());
    let marker = tables.lines().next().unwrap();
    assert_eq!(project.drift(&format!("{tables}\n{marker}\n")), ["inventory"]);
    assert_eq!(project.drift(&tables.replace("# goodfence-ue", "# other")), ["inventory"]);
    assert!(!drift::has_marker(&format!("a = '''\n{marker}\n'''\n"), marker), "a value is no comment");
    let dead = tables.replace("from = [\"Source/Game/**\"]\nto_external", "from = [\"Source/Game/**\", \"Source/Gone/**\"]\nto_external");
    assert_eq!(project.drift(&dead), ["dead-selector", "rules"]);
    let mut other = project.clone();
    other.put("Source/Game/Public/A.h", "");
    assert_eq!(other.drift(&tables), ["profiles-or-headers"]);
    other.put("Source/Game/Private/B.h", "");
    assert_eq!(other.drift(&tables), ["profiles-or-headers", "rules"]);
    project.put("Plugins/Kind/New/New.uplugin", "{}");
    assert_eq!(project.drift(&tables), ["inventory"]);
    assert_eq!(kinds(&project.complete(), "content-plugin"), ["Plugins/Kind/New/New.uplugin"]);
}

#[test]
fn other_modules_and_the_own_surface_stay_out_of_private_folders() {
    let mut project = Project::new(&[("Kind/A", "Runtime"), ("B", "Runtime"), ("C", "Runtime")]);
    let a = "Source/Kind/A";
    for file in ["Internal/Api.h", "Private/Api.h"] {
        project.put(&format!("{a}/{file}"), "");
    }
    for file in ["Classes/U.h", "Public/U.hpp", "Flat.H"] {
        project.put(&format!("{a}/{file}"), "#include \"Internal/Api.h\"\n#include <Private/Api.h>");
    }
    project.put("Source/B/file.cpp", "#include \"../Kind/A/Internal/Api.h\"\n#include \"../Kind/A/Private/Api.h\"");
    let proposal = project.complete();
    let profile = proposal.cpp.search.iter().find(|profile| profile.from == [format!("{a}/**")]).unwrap();
    assert_eq!(profile.include_roots, ["Private", "Internal", "Public", "Classes", ""].map(|dir| format!("{a}/{dir}").trim_end_matches('/').to_owned()));
    let found = project.check();
    assert_eq!(found.len(), 8, "{found:#?}");
    assert!(found.iter().all(|edge| edge.contains("> path")));

    // A person may let one module use `Internal`, by its whole folder and nothing wider.
    let id = &proposal.rules.iter().find(|rule| rule.id.starts_with("ue-internal-")).unwrap().id;
    let grant = |to: &str| {
        let (before, after) = proposal.tables().split_once(&format!("id = \"{id}\"")).map(|(a, b)| (a.to_owned(), b.to_owned())).unwrap();
        format!("{before}id = \"{id}\"\nexcept_from = [\"{to}\"]{after}")
    };
    assert!(project.drift(&grant("Source/B/**")).is_empty());
    assert_eq!(project.check_with(&grant("Source/B/**")).len(), 7);
    for wider in ["Source/**", "Source/Z/**"] {
        assert!(project.drift(&grant(wider)).contains(&"rules"), "{wider}");
    }
}

#[test]
fn a_layout_that_unreal_does_not_know_needs_a_person() {
    for (extra, why) in [
        ("Other.uproject", "descriptor-layout"), ("Nested/P.uproject", "descriptor-layout"), ("Plugins/A.uplugin", "descriptor-layout"),
        ("Plugins/A/B.uplugin", "descriptor-layout"), ("Plugins/A/Sub/C.uplugin", "nested-plugin"), ("Plugins/X/a.uplugin", "duplicate-plugin"),
        ("Plugins/Orphan/Source/X/X.Build.cs", "invalid-marker"), ("Plugins/Orphan/Lost.h", "unplaced-source"),
        ("Source/Game/Nested/Nested.Build.cs", "nested-module"), ("Source/Lost.cpp", "unplaced-source"), ("Source/Empty/A.h", "unplaced-source"),
        ("Source/X/X.Build.cs", "untyped-or-duplicate-module"), ("Source/P/Game/Game.Build.cs", "untyped-or-duplicate-module"),
        ("Source/ThirdParty/9x/9x.Build.cs", "invalid-marker"), ("Source/game/extra.h", "path-collision"), ("Source/Game/FILE.cpp", "path-collision"),
        ("source/Wrong/w.cpp", "path-collision"), ("Source/Game/Deep.Target.cs", "invalid-marker"), ("Other.Target.cs", "invalid-marker"),
        ("Source/.Target.cs", "invalid-marker"),
    ] {
        let mut project = Project::new(&[("Game", "Runtime")]).with(&"Plugins/A", &[]);
        project.put("Source/Game.Target.cs", b"\xff");
        project.complete();
        project.put(extra, "{}");
        let manual = project.manual();
        assert!(manual.iter().any(|found| found == why), "{extra}: {manual:?}");
        assert_eq!(project.propose().unwrap().tables(), "# No complete Unreal rule group");
    }
}

#[test]
fn a_descriptor_and_its_build_files_name_the_same_modules() {
    for modules in [&[("X", "Max")][..], &[("X", "")], &[("Game", "Runtime"), ("Sub/GAME", "Editor")], &[("X", "Editor"), ("Other/X", "Runtime")]] {
        assert!(!Project::new(modules).manual().is_empty(), "{modules:?}");
    }
    for name in ["Rename.Build.cs", "Game.build.cs", "Lost.cs"] {
        let mut project = Project::new(&[("Game", "Runtime")]);
        project.files.remove("Source/Game/Game.Build.cs");
        project.put(&format!("Source/Game/{name}"), "");
        assert!(project.manual().contains(&"descriptor-only-module".into()), "{name}");
        assert_eq!(kinds(&project.propose().unwrap(), "missing-marker"), [" Game"]);
    }
    let library = Project::new(&[("Main", "Runtime"), ("ThirdParty/Lib", ""), ("ThirdParty/Tool", "Editor")]).complete();
    let types: Vec<_> = library.inventory.iter().map(|row| format!("{}={}", row[1], row[3])).collect();
    assert_eq!(types, ["=", "Lib=ThirdParty", "Main=Runtime", "Tool=Editor"]);
    assert!(library.rules.iter().filter(|rule| !rule.to_external.is_empty()).all(|rule| rule.from == ["Source/Main/**"]));
}

#[test]
fn a_descriptor_that_cannot_be_read_stops_the_import_and_is_named() {
    let deep = format!("{{\"a\":{}{}}}", "[".repeat(200), "]".repeat(200));
    let many = serde_json::json!({"Modules": vec![serde_json::json!({"Name": "Game", "Type": "Runtime"}); 4097]}).to_string();
    let cases: [&[u8]; 14] = [
        b"\xff", b"\xef\xbb\xbf\xef\xbb\xbf{}", b"{\"x\":{\"a\":1,\"a\":1}}", b"{}{}", b"[]", b"{\"a\":NaN}", b"{\"a\":1e999}",
        b"{\"x\":\"\\ud800\"}", b"{\"Modules\":null}", b"{\"Modules\":[3]}", b"{\"Modules\":[{\"Name\":\"Game\",\"Type\":\"\"}]}",
        b"{\"Modules\":[{\"Name\":null,\"Type\":\"Editor\"}]}", deep.as_bytes(), many.as_bytes(),
    ];
    for raw in cases.into_iter().chain([" ".repeat((1 << 20) + 1).as_bytes()]) {
        let mut project = Project::new(&[("Game", "Runtime")]);
        project.put("Game.uproject", raw);
        let error = project.propose().unwrap_err().message;
        assert!(error.contains("Game.uproject") || error.contains("too many"), "{error}");
    }
    // What a person writes into a text is no fault.
    let mut project = Project::new(&[("Game", "Runtime")]);
    project.put("Game.uproject", b"\xef\xbb\xbf{\"Description\": \"a\\nb\", \"Modules\": [{\"Name\": \"Game\", \"Type\": \"Runtime\"}]}");
    project.complete();
    project.links.push("Plugins/Linked".into());
    assert!(project.propose().unwrap_err().message.contains("Plugins/Linked: symlink"));
    project.links = vec!["Docs/readme".into()];
    project.complete();
}

#[test]
fn a_build_file_is_read_as_text() {
    let read = |body: &str| build_file::read(format!("using X;\npublic class M : ModuleRules {{\n{body}\n}}"));
    let text = r#"
        // PublicDependencyModuleNames.Add("Comment");
        /* PrivateDependencyModuleNames.Add("Comment"); */
        string s = "PublicDependencyModuleNames.Add(\"Text\")";
        PublicDependencyModuleNames.AddRange(new string[] { "A", "B", });
        PublicIncludePathModuleNames.Add("C");
        if (Target.bBuildEditor) { PrivateDependencyModuleNames.Add(@"D"); }
        #if UE_5_0_OR_LATER
        PrivateDependencyModuleNames.AddRange(["E"]);
        #else
        PrivateDependencyModuleNames.AddRange(new List<string>() { "F" /* why */ });
        #endif
        PrivateIncludePathModuleNames = new List<string> { "G" };
        DynamicallyLoadedModuleNames.Add("Late");
        PublicIncludePaths.Add("M/Public/Sub");
        PublicIncludePaths.Add(ModuleDirectory + "/One");
        PrivateIncludePaths.AddRange(new string[] { Path.Combine(ModuleDirectory, "..", "Two"), System.IO.Path.Combine(PluginDirectory, "Three" + "x") });
        PrivateIncludePaths.Add(Path.GetFullPath(Path.Combine(ModuleDirectory, "Four")));
        if (PublicDependencyModuleNames.Contains("A")) { }
        if (Target.bBuildEditor) this.PrivateDependencyModuleNames.Add("H"); else PrivateDependencyModuleNames.Add("I");
        AddEngineThirdPartyPrivateStaticDependencies(Target, "zlib", "libPNG");
        SetupGameplayDebuggerSupport(Target);
        PublicDefinitions.Add(Own(1));
        string Own(int n) { return Path.Combine("X", "Y"); }"#;
    let file = read(text);
    let words = |all: &str| all.split(' ').map(str::to_owned).collect::<Vec<_>>();
    assert_eq!((file.public.modules, file.private.modules), (words("A B C"), words("D E F G H I zlib libPNG")));
    assert_eq!(file.public.folders, [(Base::Source, "M/Public/Sub".into()), (Base::Module, "/One".into())]);
    assert_eq!(file.private.folders, [(Base::Module, "/../Two".into()), (Base::Plugin, "/Threex".into()), (Base::Module, "/Four".into())]);
    assert!(file.unread.is_empty(), "{:?}", file.unread);

    for (body, list) in [
        ("PublicDependencyModuleNames.AddRange(Names());", "PublicDependencyModuleNames"),
        ("PublicDependencyModuleNames.Add(\"A\" + Suffix);", "PublicDependencyModuleNames"),
        ("PublicDependencyModuleNames.Add($\"A{n}\");", "PublicDependencyModuleNames"),
        ("PublicDependencyModuleNames.AddRange(new string[] { \"A\", B });", "PublicDependencyModuleNames"),
        ("PublicDependencyModuleNames.AddRange(new string[] { \"A\" }.Concat(More));", "PublicDependencyModuleNames"),
        ("PublicDependencyModuleNames.AddRange(x ? new string[] { \"A\" } : Other);", "PublicDependencyModuleNames"),
        ("PublicDependencyModuleNames.AddRange(new List<string>(Common) { \"A\" });", "PublicDependencyModuleNames"),
        ("PublicDependencyModuleNames = new List<string>(new string[] { \"A\" });", "PublicDependencyModuleNames"),
        ("PrivateDependencyModuleNames.Remove(\"A\");", "PrivateDependencyModuleNames"),
        ("PrivateDependencyModuleNames.Add(\"A\"", "PrivateDependencyModuleNames"),
        ("Fill(PrivateDependencyModuleNames);", "PrivateDependencyModuleNames"),
        ("PrivateDependencyModuleNames = Other;", "PrivateDependencyModuleNames"),
        ("PrivateIncludePaths.Add(Path.Combine(EngineDirectory, \"x\"));", "PrivateIncludePaths"),
        ("PrivateIncludePaths.Add(Path.Combine(ModuleDirectory, name));", "PrivateIncludePaths"),
        ("Shared.Fill(this, Target);", "this"),
        // The same name for the compiler.
        ("@PublicDependencyModuleNames.Add(\"A\");", "name"),
        (r#"\u0050ublicDependencyModuleNames.Add("A");"#, "name"),
        (r#"Publi\u0063DependencyModuleNames.Add("A");"#, "name"),
        ("Public\u{200b}DependencyModuleNames.Add(\"A\");", "name"),
        // Another value than the one that is written out can win.
        ("PublicDependencyModuleNames = Target.bBuildEditor ? Editors : new List<string> { \"A\" };", "PublicDependencyModuleNames"),
        ("PublicDependencyModuleNames = Common ?? new List<string> { \"A\" };", "PublicDependencyModuleNames"),
        ("PublicDependencyModuleNames = Pick(new List<string> { \"A\" });", "PublicDependencyModuleNames"),
        ("PublicDependencyModuleNames.AddRange(new Names { \"A\" });", "PublicDependencyModuleNames"),
        // The list gets another name, or is one of another module.
        ("var all = PublicDependencyModuleNames;", "PublicDependencyModuleNames"),
        ("Action<string> add = PublicDependencyModuleNames.Add;", "PublicDependencyModuleNames"),
        ("Other.PublicDependencyModuleNames.Add(\"A\");", "PublicDependencyModuleNames"),
        ("Names.ForEach(n => PublicDependencyModuleNames.Add(\"A\"));", "PublicDependencyModuleNames"),
        ("var list = typeof(ModuleRules).GetField(\"PublicDependencyModuleNames\");", "PublicDependencyModuleNames"),
        ("var self = this;", "this"),
        ("var all = new[] { this };", "this"),
        // Code of another file.
        ("AddEditorModules();", "call"),
        ("this.AddEditorModules<int>();", "call"),
        ("if (Target.bBuildEditor) base.AddEditorModules(\"A\");", "call"),
        ("AddEngineThirdPartyPrivateStaticDependencies(Target, Names);", "AddEngineThirdPartyPrivateStaticDependencies"),
    ] {
        assert_eq!(read(body).unread.into_iter().collect::<Vec<_>>(), [(3, list)], "{body}");
    }
    for (text, line) in [("", 1), ("// nothing", 1), ("\npublic class M : Shared {}", 2), ("public class M : ModuleRules, X {}", 1), ("public partial class M : ModuleRules {}", 1)] {
        assert_eq!(build_file::read(text.into()).unread, BTreeSet::from([(line, "class")]), "{text}");
    }
    for hostile in ["\"", "@\"", "$\"{", "((((", "}}}}", "PublicDependencyModuleNames", "PublicDependencyModuleNames.", "PublicIncludePaths.Add(+)", "PublicIncludePaths.Add()", "class"] {
        read(hostile);
        build_file::read(hostile.into());
    }
}

/// `Main` uses `Lib`, and `Lib` gives `Base` on to it.
fn three_modules() -> Project {
    let mut project = Project::new(&[("Main", "Runtime"), ("Lib", "Runtime"), ("Base", "Runtime"), ("Other", "Runtime")]);
    for (name, uses) in [("Main", &["Core", "Lib"][..]), ("Lib", &["Core", "Base"]), ("Base", &["Core"]), ("Other", &["Core"])] {
        project.put(&format!("Source/{name}/{name}.Build.cs"), build(uses));
        project.put(&format!("Source/{name}/Public/{name}Api.h"), format!("#pragma once\n#include \"CoreMinimal.h\"\n#include \"{name}Api.generated.h\""));
        project.put(&format!("Source/{name}/Private/{name}Impl.h"), "");
    }
    project
}

#[test]
fn a_project_in_order_is_quiet() {
    let mut project = three_modules();
    project.put("Source/Main/file.cpp", "#include \"MainApi.h\"\n#include \"LibApi.h\"\n#include <BaseApi.h>\n#include \"Lib/Public/LibApi.h\"\n#include \"GameFramework/Actor.h\"\n#include \"MainImpl.h\"");
    let proposal = project.complete();
    assert_eq!(proposal.cpp.external_headers, ["CoreMinimal.h", "GameFramework/**"]);
    assert_eq!((audit(&proposal, "unresolved"), project.check()), (0, vec![]));
    assert!(project.drift(&proposal.tables()).is_empty());
    let main = proposal.cpp.search.iter().find(|profile| profile.from == ["Source/Main/**"]).unwrap();
    let own = ["Source/Main/Private", "Source/Main/Public", "Source/Main"];
    let used = ["Source/Lib/Public", "Source/Lib", "Source/Base/Public", "Source/Base", "Source"];
    assert_eq!(main.include_roots, [&own[..], &used].concat());
}

#[test]
fn a_dependency_does_not_open_what_is_private() {
    let mut project = three_modules();
    project.put("Source/Lib/Internal/Half.h", "");
    // What `Lib` uses for itself is nothing that it gives on.
    project.put("Source/Lib/Lib.Build.cs", build(&["Core", "Base"]).replace("PublicDep", "PrivateDependencyModuleNames.Add(\"Other\"); PublicDep"));
    project.put("Source/Main/file.cpp", "#include \"Private/LibImpl.h\"\n#include \"Half.h\"\n#include \"Lib/Private/LibImpl.h\"\n#include \"LibImpl.h\"\n#include \"OtherApi.h\"");
    let found = project.check();
    // `Private/LibImpl.h` starts from the folder of the other module, as the build does it.
    assert!(found.contains(&"ue-private Source/Main/file.cpp > path Source/Lib/Private/LibImpl.h".into()), "{found:#?}");
    assert!(found.contains(&"ue-internal Source/Main/file.cpp > path Source/Lib/Internal/Half.h".into()));
    // A module that the build file does not name is no answer, and an unknown one is no pass.
    for name in ["LibImpl.h", "OtherApi.h"] {
        assert!(found.iter().any(|edge| edge.contains("unresolved") && edge.contains(name)), "{name}: {found:#?}");
    }
}

#[test]
fn the_name_of_a_module_is_the_same_in_other_letters() {
    let mut project = three_modules();
    for (name, uses) in [("Main", "lib"), ("Lib", "BASE"), ("Base", "other"), ("Other", "MAIN")] {
        project.put(&format!("Source/{name}/{name}.Build.cs"), build(&[uses]));
    }
    project.put("Source/Main/file.cpp", "#include \"LibApi.h\"\n#include \"BaseApi.h\"\n#include \"LIB/Gone.h\"");
    let proposal = project.complete();
    // Nobody names a module from outside, so nothing says that `CoreMinimal.h` belongs to the engine.
    assert!(proposal.cpp.external_headers.is_empty(), "{:?}", proposal.cpp.external_headers);
    assert_eq!(audit(&proposal, "unresolved"), 5);
}

#[test]
fn a_shipped_module_that_includes_the_editor_is_found_by_a_short_name_too() {
    let mut project = Project::new(&[("Game", "Runtime"), ("Tools", "Editor")]);
    project.put("Source/Tools/Public/Panel.h", "");
    project.put("Source/Tools/Tools.Build.cs", build(&["Core", "UnrealEd", "Game"]));
    project.put("Source/Tools/file.cpp", "#include \"CoreMinimal.h\"\n#include \"Editor.h\"\n#include \"UnrealEd/Widget.h\"");
    project.put("Source/Game/Game.Build.cs", build(&["Core", "Tools"]));
    project.put("Source/Game/file.cpp", "#include \"CoreMinimal.h\"\n#include \"Panel.h\"\n#include \"Editor.h\"\n#include \"UnrealEd/Widget.h\"");
    let found = project.check();
    assert!(found.contains(&"ue-tools Source/Game/file.cpp > path Source/Tools/Public/Panel.h".into()), "{found:#?}");
    // `Game` reaches the editor through `Tools`, so nobody can say what `Editor.h` is, and it stays an open request.
    assert!(found.iter().any(|edge| edge.contains("Source/Game/file.cpp > unresolved") && edge.contains("Editor.h")), "{found:#?}");
    // The same if the build file has a part that nobody can read.
    project.put("Source/Game/Game.Build.cs", build(&["Core"]).replace("PublicDependencyModuleNames", "Fill(PrivateDependencyModuleNames); PublicDependencyModuleNames"));
    let external = project.complete().cpp.external_headers;
    assert_eq!(external, Vec::<String>::new(), "each name is one that `Game` asks for");
    // The word of a module that is shipped without the editor is enough.
    project.put("Source/Game/Game.Build.cs", build(&["Core"]));
    project.put("Source/Game/file.cpp", "#include \"CoreMinimal.h\"\n#include \"UnrealEd/Widget.h\"");
    assert_eq!(project.check(), ["ue-editor-sdk Source/Game/file.cpp > external UnrealEd/Widget.h"]);
}

#[test]
fn nobody_calls_a_header_external_that_the_repository_could_have() {
    let mut project = three_modules();
    project.put("Source/Lib/Public/Engine/Own.h", "");
    project.put("vendor/Deep/Hidden.h", "");
    let lines = ["Engine/World.h", "Engine/Own.h", "Deep/Other.h", "hidden.h", "Lib/Gone.h", "Other.generated.h", "a/../b.h"];
    project.put("Source/Main/file.cpp", lines.map(|name| format!("#include \"{name}\"\n")).concat());
    let proposal = project.complete();
    assert_eq!(proposal.cpp.external_headers, ["CoreMinimal.h", "Deep/Other.h", "Engine/World.h"]);
    let open = kinds(&proposal, "unresolved");
    assert_eq!(open, [4, 5, 6, 7].map(|line| format!("Source/Main/file.cpp {line}")));
    // Without a build file that names other modules nothing speaks for the engine.
    for text in ["", "class M : ModuleRules { }"] {
        for name in ["Main", "Lib", "Base", "Other"] {
            project.put(&format!("Source/{name}/{name}.Build.cs"), text);
        }
        assert!(project.complete().cpp.external_headers.is_empty(), "{text}");
    }
}

#[test]
fn a_file_that_nobody_can_read_is_named_and_hides_nothing() {
    let mut project = three_modules();
    project.put("Source/Lib/Lib.Build.cs", "class M : Shared {\n PublicDependencyModuleNames.AddRange(Names()); }");
    project.put("Source/Other/Other.Build.cs", b"\xff");
    project.put("Source/Base/Public/Old.h", b"\xe9");
    project.put("Source/Main/file.cpp", "#include \"BaseApi.h\"");
    let proposal = project.complete();
    assert_eq!(kinds(&proposal, "unread-build"), ["Source/Lib/Lib.Build.cs 1 class", "Source/Lib/Lib.Build.cs 2 PublicDependencyModuleNames", "Source/Other/Other.Build.cs invalid-utf8"]);
    assert_eq!(kinds(&proposal, "unread-source"), ["Source/Base/Public/Old.h invalid-utf8"]);
    assert!(proposal.lines().iter().any(|line| line.contains("Lib.Build.cs") && line.contains("\"2\"")));
    // `Lib` could give `Base` on to `Main`, but nobody can say so.
    let found = project.check();
    assert!(found.iter().any(|edge| edge.contains("Source/Main/file.cpp > unresolved") && edge.contains("BaseApi.h")), "{found:#?}");
}

#[test]
fn a_policy_from_before_the_build_files_were_read_is_no_drift() {
    let project = three_modules();
    let proposal = project.complete();
    let mut old = proposal.cpp.clone();
    for profile in &mut old.search {
        profile.include_roots.truncate(proposal.own_folders[&profile.id]);
    }
    let policy = |cpp: &CppLayers| format!("{}\n{}\n\n{}\n", proposal.marker(), tables::cpp(cpp), tables::rules(&proposal.rules));
    assert!(project.drift(&policy(&old)).is_empty());
    let config = Config::parse(&[(FILES[0].to_owned(), format!("languages = [\"cpp\"]\n{}", policy(&old)).into())].into()).unwrap();
    let added = drift::additions(&config, &project.session().listing, &proposal);
    assert_eq!(added.iter().filter(|row| row.contains("narrow-search")).count(), 4, "{added:?}");
    // Any other list is one that nobody proposed.
    old.search[0].include_roots.push("Source".into());
    old.search[1].include_roots.pop();
    assert_eq!(project.drift(&policy(&old)), ["profiles-or-headers"]);
}

#[test]
fn a_person_can_name_headers_but_not_those_of_the_project() {
    let mut project = Project::new(&[("Game", "Runtime"), ("Tools", "Editor")]);
    project.put("Source/Game/Private/Api.h", "");
    project.put("Source/Tools/Public/Panel.h", "");
    project.put("vendor/Actor.generated.h", "");
    project.put("misc/SDK/Core.h", "");
    let includes = ["<SDK/Core.h>", "\"Actor.generated.h\"", "\"Panel.h\"", "\"Game/Missing.h\"", "\"Mine.h\""];
    project.put("Source/Game/Actor.h", includes.map(|name| format!("#include {name}\n")).concat());
    let proposal = project.complete();
    assert_eq!(audit(&proposal, "unresolved"), 5);
    let with = |change: &dyn Fn(&mut CppLayers)| {
        let mut cpp = proposal.cpp.clone();
        change(&mut cpp);
        project.drift(&format!("{}\n{}\n\n{}\n", proposal.marker(), tables::cpp(&cpp), tables::rules(&proposal.rules)))
    };
    let names = |names: &[&str]| names.iter().map(|&name| name.to_owned()).collect::<Vec<_>>();
    assert!(with(&|cpp| cpp.generated_headers = names(&["Mine.h"])).is_empty());
    assert!(with(&|cpp| cpp.external_headers = names(&["Mine.h", "ThirdSdk/**"])).is_empty());
    assert_eq!(with(&|cpp| cpp.external_headers = names(&["SDK/**"])), ["reclassified-unknown"]);
    assert_eq!(with(&|cpp| cpp.generated_headers = names(&["Panel.h"])), ["header-overlap", "reclassified-unknown"]);
    assert_eq!(with(&|cpp| cpp.uht_generated_headers = false), ["profiles-or-headers"]);
    assert_eq!(with(&|cpp| cpp.include_roots = names(&["Source"])), ["profiles-or-headers"]);
    assert_eq!(with(&|cpp| drop(cpp.internal_headers.pop())), ["profiles-or-headers"]);
    assert_eq!(with(&|cpp| cpp.search[0].include_roots.reverse()), ["profiles-or-headers"]);
    let by_hand = |from: &str| CppSearch { id: "other".into(), from: names(&[from]), include_roots: vec![], quote_roots: vec![], system_roots: vec![], entry_root: None };
    assert!(with(&|cpp| cpp.search.push(by_hand("tools/**"))).is_empty());
    assert_eq!(with(&|cpp| cpp.search.push(by_hand("Source/**"))), ["manual-profile-overlap"]);
}

#[test]
fn a_file_that_the_policy_leaves_out_is_not_covered_in_silence() {
    let mut project = Project::new(&[("Game", "Runtime")]).with(&"Plugins/vendor/Adapter", &[("Adapter", "Editor")]);
    project.config = "exclude_dirs = [\"vendor\"]\n".into();
    assert_eq!(project.manual(), ["hidden-seed"]);
    // A rule that looks at the module takes its files, whether the policy leaves them out or not.
    project.put("Source/Game/Internal/Unstable.h", "");
    let tables = project.complete().tables();
    assert!(project.drift(&tables).is_empty());
    // An exception for the module takes that rule away again.
    let from = "from = [\"Plugins/vendor/Adapter/Source/Adapter/**\"]\n";
    let granted = tables.replace(&format!("{from}to = "), &format!("{from}except_{from}to = "));
    assert_ne!(granted, tables);
    assert_eq!(project.drift(&granted), ["hidden-seed"]);
}

#[test]
fn the_audit_names_generated_headers_cycles_and_steps_between_modules() {
    let mut project = Project::new(&[("A", "Runtime"), ("B", "Editor"), ("C", "Developer")]).with(&"Plugins/Kind/Plug", &[("P", "Runtime")]);
    project.put("Plugins/Kind/Plug/Source/P/file.cpp", "#include \"../../../../../Source/A/File.h\"");
    project.put("Source/A/File.h", "#if WITH_EDITOR\n#include \"../B/File.h\"\n#else\n#include \"../C/File.h\"\n#endif\n");
    for name in ["B", "C"] {
        project.put(&format!("Source/{name}/File.h"), "#include \"../A/File.h\"");
    }
    project.put("Source/A/U.h", "#include \"U.generated.h\"\n#include \"U.generated.h\"\n#include \"File.h\"");
    project.put("Source/A/X.h", "#include \"Other.generated.h\"\n#include \"Y.generated.h\"");
    project.put("Source/A/Y.h", "#include \"Y.generated.h\"");
    project.put("vendor/Y.generated.h", "");
    let proposal = project.complete();
    let counts = ["uht-candidate", "uht-duplicate", "uht-non-final", "uht-mismatch", "tracked-takeover", "cross-module"].map(|kind| audit(&proposal, kind));
    assert_eq!(counts, [2, 4, 3, 2, 1, 5]);
    assert_eq!(kinds(&proposal, "portability"), ["Plugins/Kind/Plug/Source/P/file.cpp Source/A/File.h"]);
    assert_eq!(kinds(&proposal, "scc"), ["Source/A Source/B Source/C Source/A Source/B Source/A"]);
    assert!(kinds(&proposal, "incoming").contains(&"4 Source/A/File.h".into()), "{:?}", kinds(&proposal, "incoming"));
    // Both arms of an `#if` count, for the rules too.
    let found = project.check();
    assert!(["B", "C"].iter().all(|name| found.contains(&format!("ue-tools Source/A/File.h > path Source/{name}/File.h"))), "{found:#?}");

    let mut graph = Package::default();
    for (from, to) in [("A", "B"), ("B", "C"), ("C", "A"), ("C", "D"), ("D", "C")] {
        graph.link(from, to, (String::new(), 0));
    }
    assert_eq!(audit::shortest_cycle(&["A", "B", "C", "D"].map(str::to_owned), &graph), ["C", "D", "C"]);
}

#[test]
fn what_does_not_fit_into_a_policy_is_said() {
    let names: Vec<String> = (0..257).map(|n| format!("M{n}")).collect();
    let project = |count: usize| {
        let modules: Vec<_> = names[..count].iter().map(|name| (name.as_str(), "Runtime")).collect();
        Project::new(&modules)
    };
    let mut half = project(128);
    for name in &names[..128] {
        half.put(&format!("Source/{name}/Public/h.h"), "");
        half.put(&format!("Source/{name}/Private/a.cpp"), "");
    }
    assert_eq!((half.manual(), kinds(&half.propose().unwrap(), "rules-total")), (vec!["rules-limit".into()], vec!["257".into()]));
    assert!(project(257).manual().contains(&"profiles-limit".into()));

    // Two lists that are too long for one rule become a rule for each pair of parts.
    let mut inventory = Inventory::default();
    for name in &names {
        for (group, letter) in [(inventory::Group::Shared, "S"), (inventory::Group::Tools, "E")] {
            let dir = format!("Source/{letter}{name}");
            let module = Module { root: String::new(), name: format!("{letter}{name}"), group: Some(group), build: BuildFile::default() };
            inventory.files.insert(dir.clone(), vec![format!("{dir}/a.cpp")]);
            inventory.modules.insert(dir, module);
        }
    }
    let tools: Vec<_> = rules::propose(&inventory, &BTreeSet::new()).into_iter().filter(|rule| rule.id.starts_with("ue-tools-")).collect();
    let sizes: Vec<_> = tools.iter().map(|rule| (rule.id[rule.id.len() - 3..].to_owned(), rule.from.len(), rule.to.len())).collect();
    assert_eq!(sizes, [("001".into(), 256, 256), ("002".into(), 256, 1), ("003".into(), 1, 256), ("004".into(), 1, 1)]);
}

#[test]
fn a_database_gives_the_search_and_the_modules_only_the_rest() {
    let mut project = Project::new(&[("A", "Runtime"), ("B", "Editor")]);
    project.files.retain(|path, _| !path.ends_with("file.cpp"));
    project.put("Source/A/a.cpp", "#include \"Bridge.h\"");
    project.put("Source/A/Bridge.h", "#include <Twin.h>");
    for path in ["Source/A/Public/Twin.h", "Source/B/Public/Twin.h", "Source/B/Public/Orphan.h"] {
        project.put(path, "");
    }
    let chain = |roots: &[&str]| [vec![], roots.iter().map(|&root| root.to_owned()).collect::<Vec<_>>(), vec![]];
    let search = |n: u32, roots: &[&str]| {
        let [quote_roots, include_roots, system_roots] = chain(roots);
        CppSearch { id: format!("db-{n}-001"), from: vec!["Source/A/a.cpp".into()], include_roots, quote_roots, system_roots, entry_root: None }
    };
    let both = [&["Source/A/Public", "Source/B/Public"][..], &["Source/B/Public"]];
    let db = DBProposal {
        profiles: vec![search(1, both[0]), search(2, both[1])],
        units: both.iter().map(|roots| ("Source/A/a.cpp".into(), chain(roots))).collect(),
        ..DBProposal::default()
    };
    let proposal = propose(&project.session(), Some(&db)).unwrap();
    assert_eq!(proposal.exit_code, 0, "{:?}", proposal.notes);
    assert_eq!(proposal.cpp.search[..2], db.profiles);
    let rest: Vec<_> = proposal.cpp.search[2..].iter().map(|profile| (profile.from.join(" "), profile.include_roots.join(" "))).collect();
    assert_eq!(rest, [("Source/B/Public/Orphan.h".into(), "Source/B/Public Source/B".into())]);
    // The second search finds the header of the editor, which the first one hides.
    assert!(project.check_with(&proposal.tables()).contains(&"ue-tools Source/A/Bridge.h > path Source/B/Public/Twin.h".into()));

    project.put("Source/A/late.cpp", "");
    project.put("tools/x.cpp", "");
    let proposal = propose(&project.session(), Some(&db)).unwrap();
    assert_eq!((proposal.notes.manual["uncovered-tu"], kinds(&proposal, "other-tu")), (2, vec!["tools/x.cpp".into()]));
}

#[test]
fn many_headers_take_little_policy() {
    let mut project = three_modules();
    let small = project.complete();
    for n in 0..5000 {
        project.put(&format!("Source/Lib/Public/H{n}.h"), format!("#include \"LibApi.h\"\n#include \"H{n}.generated.h\""));
    }
    let large = project.complete();
    assert_eq!((large.tables(), audit(&large, "uht-candidate")), (small.tables(), 5004));
}

#[test]
fn a_search_that_no_check_could_carry_out_is_narrower_and_named() {
    let names: Vec<String> = (0..24).map(|n| format!("M{n}")).collect();
    let modules: Vec<_> = names.iter().map(|name| (name.as_str(), "Runtime")).collect();
    // Every module reaches the headers of all modules before it.
    let project = |headers: usize| {
        let mut project = Project::new(&modules);
        for (n, name) in names.iter().enumerate() {
            let before = names[..n].last().map_or("Core", String::as_str);
            project.put(&format!("Source/{name}/{name}.Build.cs"), build(&["Core", before]));
            for header in 0..headers {
                let include = if n == 0 { String::new() } else { format!("#include \"{before}_{header}.h\"\n") };
                project.put(&format!("Source/{name}/Public/{name}_{header}.h"), include);
            }
        }
        project.complete()
    };
    let (small, large) = (project(50), project(900));
    assert_eq!((kinds(&small, "search-too-large").len(), audit(&small, "unresolved")), (0, 0));
    assert_eq!((kinds(&large, "search-too-large").len(), audit(&large, "unresolved")), (24, 23 * 900));
    assert!(large.cpp.search.iter().all(|profile| profile.include_roots.len() == large.own_folders[&profile.id]));
}

/// `Game` depends on `Bridge`, which depends on `Engine` in the list `list`.
fn behind_a_bridge(list: &str) -> Project {
    let mut project = Project::new(&[("Game", "Runtime"), ("Bridge", "Runtime")]);
    project.put("Source/Game/Game.Build.cs", build(&["Bridge"]));
    project.put("Source/Bridge/Bridge.Build.cs", build(&["Engine"]).replace("PublicDependencyModuleNames", list));
    project.put("Source/Game/file.cpp", "#include \"Engine/World.h\"");
    project
}

#[test]
fn a_private_dependency_is_the_affair_of_its_module() {
    let external = |project: &Project| project.complete().cpp.external_headers;
    assert_eq!(external(&behind_a_bridge("PublicDependencyModuleNames")), ["Engine/**"]);
    let mut project = behind_a_bridge("PrivateDependencyModuleNames");
    assert!(external(&project).is_empty());
    assert!(project.check().iter().any(|edge| edge.contains("Source/Game/file.cpp > unresolved")));
    project.put("Source/Bridge/file.cpp", "#include \"Engine/World.h\"");
    assert_eq!(external(&project), ["Engine/**"], "the module itself uses it");

    let tables = project.complete().tables();
    assert_eq!(project.check_with(&tables), ["ue-engine Source/Game/file.cpp > external Engine/World.h"], "but it is not passed on");
    assert!(project.drift(&tables).is_empty());

    // A policy from the time when it was passed on.
    let old = behind_a_bridge("PublicDependencyModuleNames").complete().tables();
    assert_eq!(project.drift(&old), ["engine-headers"]);
    // Nobody knows what a line that nobody can read gives to the module.
    project.put("Source/Game/Game.Build.cs", build(&["Bridge"]).replace("PublicDep", "Fill(this); PublicDep"));
    assert!(project.drift(&old).is_empty());
    assert!(!project.complete().tables().contains("ue-engine-"));

    // The same holds for the editor, and for a part that nobody can read.
    for (hidden, is_open) in [
        ("PrivateDependencyModuleNames.Add(\"UnrealEd\");", false),
        ("PublicDependencyModuleNames.Add(\"UnrealEd\");", true),
        ("PrivateDependencyModuleNames.AddRange(Names());", false),
        ("PublicDependencyModuleNames.AddRange(Names());", true),
    ] {
        let mut project = behind_a_bridge("PublicDependencyModuleNames");
        let text = build(&["Engine"]).replace("PublicDep", &format!("{hidden} PublicDep"));
        project.put("Source/Bridge/Bridge.Build.cs", text);
        assert_eq!(external(&project).is_empty(), is_open, "{hidden}");
    }
}

#[test]
fn code_that_moves_from_the_editor_into_the_game_is_found() {
    let mut project = Project::new(&[("Game", "Runtime"), ("Tools", "Editor")]);
    project.put("Source/Tools/Tools.Build.cs", build(&["Core", "UnrealEd"]));
    project.put("Source/Tools/Task.cpp", "#include \"CoreMinimal.h\"\n#include \"Editor.h\"\n#include \"Kismet2/Utils.h\"");
    project.put("Source/Game/file.cpp", "#include \"CoreMinimal.h\"");
    for uses in [&["Core"][..], &["Core", "UnrealEd"]] {
        let mut project = project.clone();
        project.put("Source/Game/Game.Build.cs", build(&["Core"]));
        let proposal = project.complete();
        assert_eq!(proposal.cpp.external_headers, ["CoreMinimal.h", "Editor.h", "Kismet2/**"]);
        let tables = proposal.tables();
        assert!((project.check(), project.drift(&tables)) == (vec![], vec![]));

        project.put("Source/Game/Game.Build.cs", build(uses));
        let task = project.files.remove("Source/Tools/Task.cpp").unwrap();
        project.put("Source/Game/Task.cpp", task);
        let found = project.check_with(&tables);
        assert_eq!(found, ["Editor.h", "Kismet2/Utils.h"].map(|name| format!("ue-editor-sdk Source/Game/Task.cpp > external {name}")));
    }
    // A policy that declares such a header and lets the game use it is not the proposed one.
    project.put("Source/Game/Game.Build.cs", build(&["Core"]));
    let tables = project.complete().tables();
    let open = tables.replace("to_external = [\"Editor.h\", ", "to_external = [");
    assert_ne!(open, tables);
    assert_eq!(project.drift(&open), ["editor-headers"]);
    // Neither is one that lets the game use the editor itself.
    let open = tables.replace(", \"UnrealEd/**\"]", "]");
    assert_ne!(open, tables);
    assert_eq!(project.drift(&open), ["rules"]);
    // Another header of the editor module needs no other policy.
    project.put("Source/Tools/more.cpp", "#include \"Late.h\"");
    assert!(project.drift(&tables).is_empty());
}

#[test]
fn the_rule_about_the_editor_has_room_for_all_of_its_headers() {
    let mut project = Project::new(&[("Game", "Runtime"), ("Tools", "Editor")]);
    project.put("Source/Tools/Tools.Build.cs", build(&["UnrealEd"]));
    let lines: Vec<String> = (0..300).map(|n| format!("#include \"Only{n:03}.h\"")).collect();
    project.put("Source/Tools/Task.cpp", lines.join("\n"));
    let tables = project.propose().unwrap().tables();
    // The policy accepts 256 names, and the two folders of the editor are always there.
    assert_eq!(tables.matches("\"Only").count(), 2 * 254);
    assert!(project.drift(&tables).is_empty());
}
