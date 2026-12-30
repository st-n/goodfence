//! Whole projects in memory: what the index says about them, and which changes of them need a receipt.
use super::{super::ctx::*, *};
use crate::{
    authority::layers::{Layers, csharp::{Assembly, Csharp}},
    graph::{Role, Roles, Rule},
    types::ErrorKind,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const DEF: &str = "Assets/Game/Game.asmdef";
const REF: &str = "Assets/Remote/Link.asmref";
const MEMBER: &str = "Assets/Game/Code.cs";
const REMOTE: &str = "Assets/Remote/Code.cs";
const PACKAGES: &str = "Packages/manifest.json";
const CONFIG: &str = ".goodfence/config.toml";
const GUID: &str = "aB01aB01aB01aB01aB01aB01aB01aB01";

/// A tree. A script is never read, so its content only matters for a comparison.
#[derive(Clone, Default)]
struct Files {
    raw: BTreeMap<String, Vec<u8>>,
    blocked: BTreeMap<String, String>,
}

impl Read for BTreeMap<String, Vec<u8>> {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        Ok(paths.iter().map(|path| self.get(*path).cloned()).collect())
    }
}

impl Files {
    fn new(paths: &[&str]) -> Self {
        paths.iter().fold(Self::default(), |files, path| files.raw(path, format!("class C {{}} // {path}")))
    }
    fn raw(mut self, path: &str, raw: impl Into<Vec<u8>>) -> Self {
        self.raw.insert(path.into(), raw.into());
        self
    }
    fn json(self, path: &str, value: Value) -> Self {
        self.raw(path, value.to_string())
    }
    fn game(self) -> Self {
        self.json(DEF, json!({"name": "Game"}))
    }
    fn blocked(mut self, path: &str, cause: &str) -> Self {
        self.blocked.insert(path.into(), cause.into());
        self
    }
    fn without(mut self, path: &str) -> Self {
        self.raw.remove(path);
        self
    }
    fn listing(&self) -> Listing {
        let mut listing = Listing::new(self.raw.keys().map(|path| (path, 0o100_644)));
        listing.blocked.clone_from(&self.blocked);
        listing
    }
    fn ask<T>(&self, cfg: &Layers, ask: impl FnOnce(&Ctx<'_>) -> T) -> T {
        ask(&Ctx { files: &[], cfg, listing: &self.listing(), read: &self.raw, includes: &|_| true, unity: None })
    }
    fn read_with(&self, external_assemblies: Vec<Assembly>) -> descriptor::Result<UnityIndex> {
        let csharp = Csharp { unity: true, external_assemblies, ..Csharp::default() };
        self.ask(&Layers { csharp: Some(csharp), ..Layers::default() }, project::index)
    }
    fn index(&self) -> UnityIndex {
        self.read_with(vec![]).unwrap()
    }
    /// The path and the cause of a mistake that a finding can name.
    fn broken(&self) -> (String, String) {
        match self.read_with(vec![]) {
            Err(Stop::Broken { path, cause, .. }) => (path, cause),
            Err(Stop::Refused(err)) => panic!("{err}"),
            Ok(index) => panic!("{index:?}"),
        }
    }
    fn refused(&self) -> String {
        match self.read_with(vec![]) {
            Err(Stop::Refused(err)) => err.message,
            other => panic!("{other:?}"),
        }
    }
}

fn external(name: &str, guid: Option<&str>) -> Assembly {
    Assembly { name: name.into(), guid: guid.map(str::to_ascii_lowercase) }
}
fn roles(source: &[Role], destination: &[Role]) -> Roles {
    Roles { source: source.iter().copied().collect(), destination: destination.iter().copied().collect() }
}
/// `path:`, `external:` or nothing for each reference.
fn targets(index: &UnityIndex) -> Vec<String> {
    index.refs.iter().map(|r| r.paths.iter().chain(&r.externals).cloned().collect::<Vec<_>>().join(" ")).collect()
}
fn meta(guid: &str) -> String {
    format!("fileFormatVersion: 2\nguid: {guid}\nImporter:\n  guid: ignored\n")
}

#[test]
fn only_what_unity_looks_at_is_read() {
    let (script, package) = ("Assets/G/external/X.g.cs", "Packages/com.g/build/Test.CS");
    let files = Files::new(&[
        script, package, "Assets/G/Widget.cs.meta", "Library/PackageCache/Bad.asmdef", "Src/X.cs", "Src/Game.ASMDEF",
        "Packages/com.g/Samples~/Game.asmdef", "Assets/.hidden/Thing.ASMREF", "Assets/.hidden.cs", "Assets/foo~/Other/Bad.asmref",
        "Packages/com.g/Test.asmref.meta",
    ]);
    let index = files.game().blocked("Assets/.tmp", "symlink").blocked("Assets/temp~", "symlink").index();
    let owners = [(DEF, "Game"), (script, "Assembly-CSharp"), (package, "Assembly-CSharp")];
    assert_eq!(index.owners, owners.map(|(path, owner)| (path.into(), owner.into())).into());
    assert!(index.roles.keys().eq(index.owners.keys()));
}

#[test]
fn a_link_or_an_odd_spelling_is_named() {
    for (path, cause) in [
        ("Assets", "symlink"), ("Packages", "symlink"), ("Packages/com.x", "symlink"), (DEF, "gitlink"), (REF, "unsafe-path"),
        ("Assets/Game/Game.asmdef.meta", "unsafe-path"), (PACKAGES, "symlink"), ("Assets/G/X.cs", "unsafe-path"),
    ] {
        let files = Files::new(&["Assets/Good.cs"]).blocked(path, cause);
        assert_eq!(files.broken(), (path.into(), cause.into()));
    }
    for name in ["Game.ASMDEF", "Link.Asmref", "Game.asmDef.meta", "Game.asmdef.META"] {
        let path = format!("Assets/{name}");
        assert_eq!(Files::new(&[&path]).broken(), (path, "unity-descriptor-case".into()));
    }
    assert_eq!(Files::new(&["Packages/X.cs", "Other/Assets/Bad.cs"]).broken().1, "unity-missing-assets");
}

#[test]
fn two_spellings_or_two_providers_are_a_mistake() {
    let game = || Files::default().game();
    for (files, cause) in [
        (Files::new(&["Assets/É.cs", "Assets/e\u{301}.cs"]), "unity-path-collision"),
        (Files::new(&["Assets/One/X.cs", "Assets/one/Sub/Y.cs"]), "unity-path-collision"),
        (game().raw("Assets/Game/game.asmdef.meta", meta(GUID)), "unity-path-collision"),
        (game().json("Assets/O/X.asmdef", json!({"name": "Game"})), "unity-duplicate-name"),
        (game().json("Assets/O/X.asmdef", json!({"name": "gAME"})), "unity-duplicate-name"),
        (game().json("Assets/Game/More.asmdef", json!({"name": "More"})), "unity-multiple-markers"),
        (game().json("Assets/Game/Ref.asmref", json!({"reference": "Else"})), "unity-multiple-markers"),
        (
            game().raw("Assets/Game/Game.asmdef.meta", meta(GUID)).json("Assets/Q/Q.asmdef", json!({"name": "Q"}))
                .raw("Assets/Q/Q.asmdef.meta", meta(&GUID.to_lowercase())),
            "unity-duplicate-guid",
        ),
    ] {
        assert_eq!(files.broken().1, cause);
    }
}

#[test]
fn json_is_read_strictly() {
    for raw in [
        "", "[]", "null", "{\"name\":\"a\",}", "{\"name\":\"a\"}[]", "{\"name\":\"a\"/* comment */}", "{\"name\":\"a\"", "{\"name\":\"a}",
        "{\"name\":\"a\",\"n\\u0061me\":\"b\"}", "{\"name\":\"a\",\"rootNamespace\":\"\\ud800\"}", "{\"name\":\"a\",\"rootNamespace\":\"\\u0000\"}",
        "}", "\u{feff}\u{feff}{\"name\":\"x\"}", "{\"name\":\"a\nb\"}",
    ] {
        assert_eq!(Files::default().raw(DEF, raw).broken(), (DEF.into(), "unity-json".into()), "{raw:?}");
    }
    for (raw, cause) in [(&b"{\"name\":\"a\"}\0"[..], "unity-nul"), (b"{\"name\":\"\xff\"}", "unity-encoding")] {
        assert_eq!(Files::default().raw(DEF, raw).broken().1, cause);
    }
    for raw in [
        "{\"a\":{\"x\":1,\"x\":2}}", "{\"a\":[NaN]}", "{\"a\":Infinity}", "{\"a\":-Infinity}", "{\"a\":[1e999]}", "{\"a\":[{\"\\udc00\":0}]}",
        "{\"\\u0000\":true}",
    ] {
        assert_eq!(Files::default().game().raw(PACKAGES, raw).broken(), (PACKAGES.into(), "unity-json".into()), "{raw:?}");
    }
}

#[test]
fn nesting_is_limited_before_the_text_is_parsed() {
    let nested = |n: usize| format!("{{\"x\":{}{}{}}}", "[".repeat(n - 1), json!("}\"\\[{".repeat(100)), "]".repeat(n - 1));
    let files = |raw: String| Files::default().game().raw(PACKAGES, raw);
    assert_eq!(files(nested(32)).index().names, ["Game".to_owned()].into());
    for raw in [nested(33), nested(10_000), "[".repeat(100_000)] {
        assert!(files(raw).refused().contains("unity-json-depth-cap"));
    }
}

#[test]
fn an_assembly_file_has_known_fields_only() {
    let full = format!("GUID:{GUID}");
    for (change, cause) in [
        (json!({"name": " "}), "unity-invalid-name"), (json!({"name": null}), "unity-invalid-name"), (json!({"name": "../A"}), "unity-invalid-name"),
        (json!({"name": "GUID:bad"}), "unity-invalid-name"), (json!({"bogus": false}), "unity-asmdef-fields"),
        (json!({"rootNamespace": 42}), "unity-asmdef-fields"), (json!({"allowUnsafeCode": 0}), "unity-boolean"),
        (json!({"noEngineReferences": null}), "unity-boolean"), (json!({"overrideReferences": "true"}), "unity-boolean"),
        (json!({"references": {}}), "unity-array"), (json!({"references": [""]}), "unity-invalid-entry"),
        (json!({"references": ["A", "A"]}), "unity-duplicate-entry"),
        (json!({"references": [full, full.to_lowercase().replace("guid", "GUID")]}), "unity-duplicate-entry"),
        (json!({"references": ["A", "A", "a/b"]}), "unity-invalid-reference"),
        (json!({"references": ["GUID:bad"]}), "unity-invalid-reference"), (json!({"references": [full.to_lowercase()]}), "unity-invalid-reference"),
        (json!({"references": [false]}), "unity-invalid-entry"), (json!({"includePlatforms": ["A", "A"]}), "unity-duplicate-entry"),
        (json!({"excludePlatforms": [true]}), "unity-invalid-entry"),
        (json!({"includePlatforms": ["Editor"], "excludePlatforms": ["Linux"]}), "unity-platform-conflict"),
        (json!({"defineConstraints": "FOO"}), "unity-array"), (json!({"optionalUnityReferences": ["Other"]}), "unity-optional-references"),
        (json!({"precompiledReferences": ["foo.dll"]}), "unity-precompiled-references"),
        (json!({"overrideReferences": true, "precompiledReferences": ["../f.dll"]}), "unity-precompiled-references"),
        (json!({"overrideReferences": true, "precompiledReferences": ["foo.exe"]}), "unity-precompiled-references"),
        (json!({"versionDefines": {}}), "unity-array"), (json!({"versionDefines": [null]}), "unity-version-define"),
        (json!({"versionDefines": [{"name": "X", "define": "Z"}]}), "unity-version-define"),
        (json!({"versionDefines": [{"name": "X", "expression": 1, "define": "Z"}]}), "unity-version-define"),
        (json!({"versionDefines": [{"name": "X", "expression": "", "define": "Z", "other": ""}]}), "unity-version-define"),
    ] {
        let mut doc = json!({"name": "Game"});
        doc.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
        assert_eq!(Files::default().json(DEF, doc).broken(), (DEF.into(), cause.into()), "{change}");
    }
    for value in [
        json!({}), json!({"reference": ""}), json!({"reference": ["Game"]}), json!({"reference": "../X"}),
        json!({"reference": format!("GUID:{}", "x".repeat(32))}), json!({"reference": "A", "name": "x"}),
    ] {
        assert_eq!(Files::default().json(REF, value).broken().0, REF);
    }
}

#[test]
fn a_local_package_stays_below_its_folder() {
    let files = |deps: Value| {
        let files = Files::new(&["Assets/X.cs", "Packages/com.local/package.json", "Packages/Samples~/README"]);
        files.json(PACKAGES, json!({"dependencies": deps}))
    };
    files(json!({"x": "file:./com.local", "y": "1.2.3", "z": "https://example.invalid/foo.git"})).index();
    for deps in [
        json!([]), json!(null), json!({"a": 1}), json!({"a": "file:"}), json!({"a": "file:/com.local"}), json!({"a": "file:C:/tmp"}),
        json!({"a": "file://server/share"}), json!({"a": "file:com%2elocal"}), json!({"a": "file:..\\Assets"}), json!({"a": "file:../../x"}),
        json!({"a": "file:other/../../Packages/com.local"}), json!({"a": "file:missing"}), json!({"a": "file:com.local/package.json"}),
        json!({"a": "file:Samples~"}), json!({"a": "file:."}),
    ] {
        files(deps).broken();
    }
    let through = files(json!({"x": "file:bad/../com.local"})).blocked("Packages/bad", "unsafe-path");
    assert_eq!(through.broken().0, "Packages/bad");
}

#[test]
fn a_sidecar_gives_one_guid_to_a_file_that_is_there() {
    let side = format!("{DEF}.meta");
    let link = |guid: &str| json!({"reference": format!("GUID:{guid}")});
    for text in [meta(GUID), format!("\u{feff}guid \t:\t{GUID} \r\n"), format!("fileFormatVersion: 2\rguid: {GUID}\rImporter:\r  guid: x")] {
        let index = Files::default().game().raw(&side, text).json(REF, link(&GUID.to_uppercase())).index();
        assert_eq!(targets(&index), [DEF]);
    }
    let long = "1".repeat(33);
    for text in ["", "guid: xyz", "  guid: 11111111111111111111111111111111", &format!("guid: {long}"), &format!("guid: {GUID}\nguid: {GUID}")] {
        assert_eq!(Files::default().game().raw(&side, text).broken().0, side);
    }
    // An old sidecar provides nothing.
    let index = Files::new(&["Assets/X.cs"]).raw(&side, meta(GUID)).json(REF, link(GUID)).index();
    assert_eq!(targets(&index), [""]);
}

#[test]
fn every_limit_ends_without_a_verdict() {
    let mut large = Files::default();
    for i in 0..16 {
        let mut raw = json!({"name": format!("X{i}")}).to_string();
        raw.extend(std::iter::repeat_n(' ', (1 << 20) - raw.len()));
        large = large.raw(&format!("Assets/{i}/X.asmdef"), raw);
    }
    assert_eq!(large.index().names.len(), 16);
    assert!(large.clone().raw(PACKAGES, "{}").refused().contains("unity-metadata-byte-cap"));
    let mut one = large.raw["Assets/0/X.asmdef"].clone();
    one.push(b' ');
    assert!(Files::default().raw(DEF, one).refused().contains("unity-metadata-byte-cap"));

    let mut many = Files::default().game().raw(&format!("{DEF}.meta"), meta(GUID)).raw(PACKAGES, "{}");
    for i in 0..4093 {
        many = many.json(&format!("Assets/{i}/R.asmref"), json!({"reference": "Game"}));
    }
    assert_eq!(many.index().refs.len(), 4093);
    assert!(many.json(REF, json!({"reference": "Game"})).refused().contains("unity-metadata-count-cap"));

    // A chain of all assemblies, which also must not use the stack for each step.
    let mut chain = Files::default();
    for i in 0..1024 {
        chain = chain.json(&format!("Assets/{i}/X.asmdef"), json!({"name": i.to_string(), "references": [(i + 1).to_string()]}));
    }
    assert_eq!(chain.index().names.len(), 1024);
    assert!(chain.game().refused().contains("unity-metadata-count-cap"));

    let names: Vec<_> = (0..4095).map(|i| format!("R{i}")).collect();
    let entries = |libraries: &[&str]| {
        Files::default().json(DEF, json!({"name": "G", "overrideReferences": true, "references": names, "precompiledReferences": libraries}))
    };
    assert_eq!(entries(&["File.dll"]).index().refs.len(), 4096);
    assert!(entries(&["File.dll", "Other.dll"]).refused().contains("unity-entry-cap"));
    let versions = |n: usize| {
        let deps: serde_json::Map<_, _> = (0..n).map(|i| (format!("p{i}"), json!("1.0.0"))).collect();
        Files::default().game().json(PACKAGES, json!({"dependencies": deps}))
    };
    versions(4096).index();
    assert!(versions(4097).refused().contains("unity-entry-cap"));
}

#[test]
fn a_name_from_outside_needs_a_setting() {
    let names = ["UnityEditor", "UnityEditor.TestRunner", "UnityEngine.TestRunner", "Plugin", "plugin"];
    let files = Files::new(&["Assets/Remote/Test.cs"])
        .json(DEF, json!({"name": "Game", "references": names, "overrideReferences": true, "precompiledReferences": ["Foo.dll", "nunit.framework.dll"]}))
        .json(REF, json!({"reference": format!("GUID:{GUID}")}));
    let known = files.read_with(vec![external("Plugin", Some(GUID)), external("dll:Foo.dll", None)]).unwrap();
    let mut found = targets(&known);
    found.sort();
    assert_eq!(found, [
        "", "asm:Plugin", "asm:Plugin", "asm:UnityEditor", "asm:UnityEditor.TestRunner", "asm:UnityEngine.TestRunner", "dll:Foo.dll",
        "dll:nunit.framework.dll",
    ]);
    // An `.asmref` to it owns the scripts below, and nothing proves that they are no runtime code.
    assert_eq!((&*known.owners[REF], &*known.owners["Assets/Remote/Test.cs"]), ("Plugin", "Plugin"));
    assert_eq!(known.roles[REF], roles(&[Role::Runtime], &[Role::Runtime]));
    assert_eq!(targets(&files.index()).iter().filter(|name| name.is_empty()).count(), 4);
    // What the repository has goes first.
    let local = files.json("Assets/SDK/S.asmdef", json!({"name": "UnityEditor"})).index();
    assert!(targets(&local).contains(&"Assets/SDK/S.asmdef".into()));
}

#[test]
fn the_nearest_file_above_owns_a_script() {
    let (nested, script) = ("Assets/Game/Child/Child.asmdef", "Assets/Game/Child/A.cs");
    let (deep, unknown, below) = ("Assets/Remote/Deep/B.cs", "Assets/Remote/Deep/Sub/Ref.asmref", "Assets/Remote/Deep/Sub/U.cs");
    let files = Files::new(&["Assets/Game/A.cs", script, deep, below])
        .game()
        .json(nested, json!({"name": "Child", "references": ["Game"]}))
        .raw(&format!("{nested}.meta"), meta(GUID))
        .json(REF, json!({"reference": format!("GUID:{GUID}")}))
        .json(unknown, json!({"reference": "Missing"}))
        .json("Packages/P/R.asmref", json!({"reference": "Missing"}));
    let index = files.index();
    for path in [script, deep, REF, nested] {
        assert_eq!(index.owners[path], "Child", "{path}");
    }
    assert_eq!(index.owners["Assets/Game/A.cs"], "Game");
    // Its own reference has no target, so the one above it still decides.
    assert_eq!((&*index.owners[below], &*index.owners[unknown]), ("Child", "Child"));
    assert_eq!(index.owners["Packages/P/R.asmref"], "Assembly-CSharp");
    let site = &index.refs.iter().find(|r| r.source == unknown).unwrap().site;
    assert_eq!((site.0, &*site.2, &*site.3), (1, "cs-asmref", "Child"));
}

#[test]
fn a_circle_names_its_members_and_nobody_else() {
    let files = Files::default()
        .json(DEF, json!({"name": "Alpha", "references": ["Gamma", "Leaf"]}))
        .raw(&format!("{DEF}.meta"), meta(GUID))
        .json("Assets/B/B.asmdef", json!({"name": "Beta", "references": [format!("GUID:{GUID}")]}))
        .json("Assets/C/C.asmdef", json!({"name": "Gamma", "references": ["Beta"]}))
        .json("Assets/D/D.asmdef", json!({"name": "Leaf"}));
    let Err(Stop::Broken { path, cause, detail }) = files.read_with(vec![]) else { panic!("no circle") };
    assert_eq!((&*path, &*cause, &*detail), (DEF, "unity-assembly-cycle", "('Alpha', 'Beta', 'Gamma')"));
    for name in ["Game".into(), format!("GUID:{GUID}")] {
        let files = Files::default().json(DEF, json!({"name": "Game", "references": [name]})).raw(&format!("{DEF}.meta"), meta(GUID));
        assert_eq!(files.broken(), (DEF.into(), "unity-self-reference".into()));
    }
}

fn group(fields: Value) -> Files {
    let mut doc = json!({"name": "Game"});
    doc.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
    let name = doc["name"].clone();
    Files::new(&[MEMBER, REMOTE]).json(DEF, doc).json(REF, json!({"reference": name}))
}

#[test]
fn only_settings_prove_that_code_is_no_runtime_code() {
    for fields in [
        json!({"defineConstraints": ["!UNITY_INCLUDE_TESTS"]}), json!({"defineConstraints": ["UNITY_INCLUDE_TESTS || FOO"]}),
        json!({"defineConstraints": ["UNITY_EDITOR"]}), json!({"includePlatforms": ["Editor", "Android"]}), json!({"includePlatforms": ["editor", "Android"]}),
        json!({"excludePlatforms": ["Editor"]}), json!({"references": ["UnityEditor.TestRunner"]}), json!({"name": "Assembly-CSharp-Editor"}),
        json!({"versionDefines": [{"name": "Foo", "expression": "1", "define": "UNITY_INCLUDE_TESTS"}]}), json!({"name": "Game.Editor"}),
    ] {
        let index = group(fields.clone()).index();
        assert!(index.roles.values().all(|roles| roles.source == [Role::Runtime].into()), "{fields}");
    }
    let (editor, tests) = (Role::Editor, Role::Tests);
    for (fields, expected) in [
        (json!({"includePlatforms": ["Editor"]}), &[editor][..]), (json!({"includePlatforms": ["editor"]}), &[editor]),
        (json!({"includePlatforms": ["Editor", "EDITOR"]}), &[editor]),
        (json!({"defineConstraints": ["OTHER", "  UNITY_INCLUDE_TESTS\t"]}), &[tests]),
        (json!({"optionalUnityReferences": ["TestAssemblies"]}), &[tests]),
        (json!({"includePlatforms": ["Editor"], "defineConstraints": ["UNITY_INCLUDE_TESTS"]}), &[editor, tests]),
    ] {
        let index = group(fields.clone()).index();
        assert_eq!(index.roles.len(), 4);
        assert!(index.roles.values().all(|found| *found == roles(expected, expected)), "{fields}");
    }
}

#[test]
fn names_and_folders_only_add_to_the_destination() {
    let runtime = Role::Runtime;
    for (name, extra) in [
        ("Game.Editor", &[Role::Editor][..]), ("Editor.Tool.Tests.Data", &[Role::Editor, Role::Tests]), ("GameTests", &[Role::Tests]),
        ("Game.EditorTests", &[Role::Tests]), ("Game.MyEditor", &[]), ("game.editor.tests", &[]), ("GameTests.Data", &[]),
    ] {
        let expected = roles(&[runtime], &[&[runtime], extra].concat());
        assert!(group(json!({"name": name})).index().roles.values().all(|found| *found == expected), "{name}");
    }
    let editor = "Assets/Remote/Editor/Y.cs";
    let files = Files::new(&[REMOTE, editor]).json("Packages/Game/Tests/X.asmdef", json!({"name": "Game"})).json(REF, json!({"reference": "Game"}));
    let index = files.index();
    assert_eq!(index.roles[editor], roles(&[runtime], &[runtime, Role::Editor, Role::Tests]));
    assert_eq!(index.roles[REMOTE], roles(&[runtime], &[runtime, Role::Tests]));
    let notices = [(REMOTE, "Game"), (editor, "Game")].map(|(path, owner)| format!("Unity explicit membership mismatch '{path}' in '{owner}'"));
    assert_eq!(index.notices, notices);
}

#[test]
fn a_script_without_an_assembly_file_gets_a_default_assembly() {
    let (script, editor, other) = ("Assets/Plugins/Tests/X.cs", "Assets/Editor/Tests/Y.cs", "Assets/Editors/MyTests/Z.cs");
    let index = Files::new(&[script, editor, other, "Packages/Plugins/P.cs"]).index();
    let (runtime, default) = (Role::Runtime, Role::Default);
    assert_eq!(index.roles[script], roles(&[runtime, default], &[runtime, default, Role::Tests]));
    assert_eq!(index.roles[editor], roles(&[Role::Editor, default], &[Role::Editor, default, Role::Tests]));
    assert_eq!(index.roles[other], roles(&[runtime, default], &[runtime, default]));
    assert_eq!(index.notices, [
        format!("Unity default ownership '{editor}' in Assembly-CSharp-Editor"),
        format!("Unity default ownership '{other}' in Assembly-CSharp"),
        format!("Unity default ownership '{script}' in Assembly-CSharp"),
        format!("Unity legacy first-pass folder '{script}'"),
        "Unity default ownership 'Packages/Plugins/P.cs' in Assembly-CSharp".into(),
    ]);
}

#[test]
fn unity_reads_its_folders_in_any_case() {
    let (runtime, default) = (Role::Runtime, Role::Default);
    let base = Files::new(&["Assets/Code.cs"]).raw(CONFIG, POLICY);
    let moved = |to: &str| base.clone().without("Assets/Code.cs").raw(to, base.raw["Assets/Code.cs"].clone());
    for folder in ["Editor", "editor", "EDITOR", "eDiToR", "Deep/editor/Deeper"] {
        let path = format!("Assets/{folder}/Code.cs");
        let index = moved(&path).index();
        assert_eq!((&*index.owners[&path], &index.roles[&path].source), ("Assembly-CSharp-Editor", &[Role::Editor, default].into()), "{path}");
        assert!(asked(&base, &moved(&path)).starts_with('#'), "{path}");
    }
    // `Tests` is a name that people agree on, and Unity gives it no meaning.
    for folder in ["Runtime", "Editors", "Edıtor", "tests"] {
        let path = format!("Assets/{folder}/Code.cs");
        let index = moved(&path).index();
        assert_eq!((&*index.owners[&path], &index.roles[&path]), ("Assembly-CSharp", &roles(&[runtime, default], &[runtime, default])), "{path}");
        assert_eq!(transition(&base, &moved(&path), vec![], "c1").0, [""; 0], "{path}");
    }
    for folder in ["Plugins", "plugins", "STANDARD ASSETS", "pro standard assets", "iPhone Standard Assets"] {
        let path = format!("Assets/{folder}/Code.cs");
        assert!(moved(&path).index().notices.contains(&format!("Unity legacy first-pass folder '{path}'")), "{path}");
    }
}

#[test]
fn an_editor_folder_below_an_assembly_file_moves_nothing() {
    for folder in ["Editor", "editor"] {
        let path = format!("Assets/Game/{folder}/X.cs");
        let index = Files::new(&[&path]).game().index();
        assert_eq!((&*index.owners[&path], &index.roles[&path]), ("Game", &roles(&[Role::Runtime], &[Role::Runtime, Role::Editor])), "{path}");
    }
}

#[test]
fn a_reference_without_a_target_leaves_its_scripts_where_they_were() {
    let (link, script, deeper) = ("Assets/Game/Sub/Link.asmref", "Assets/Game/Sub/Code.cs", "Assets/Game/Sub/Sub/Code.cs");
    let missing = json!({"reference": "Missing"});
    let files = Files::new(&[script, deeper])
        .json(DEF, json!({"name": "Game", "includePlatforms": ["Editor"]}))
        .json(link, missing.clone())
        .json("Assets/Game/Sub/Sub/Link.asmref", missing.clone());
    let index = files.index();
    for path in [link, script, deeper, "Assets/Game/Sub/Sub/Link.asmref"] {
        assert_eq!((&*index.owners[path], &index.roles[path]), ("Game", &roles(&[Role::Editor], &[Role::Editor])), "{path}");
    }
    assert!(index.notices.iter().any(|line| line.contains(link) && line.contains("'Missing'") && line.contains("'Game'")), "{:?}", index.notices);
    // A package that is not in the repository can have the target. Then the scripts are what they were, or its own.
    let index = files.json(PACKAGES, json!({"dependencies": {"com.x": "1.0.0"}})).index();
    let all = [Role::Runtime, Role::Editor, Role::Tests];
    assert_eq!((&*index.owners[script], &index.roles[script]), ("Game", &roles(&[Role::Editor, Role::Runtime], &all)));
    assert_eq!(index.roles[DEF].source, [Role::Editor].into());
    // Without an assembly file above, the default assemblies take them.
    let editor = "Assets/Remote/editor/X.cs";
    let index = Files::new(&[REMOTE, editor]).json(REF, missing).index();
    assert_eq!((&*index.owners[REMOTE], &*index.owners[editor]), ("Assembly-CSharp", "Assembly-CSharp-Editor"));
}

#[test]
fn a_file_above_a_folder_of_unity_adds_its_roles_to_it() {
    let paths = ["Assets/X.cs", "Assets/Deep/Editor/X.cs", "Assets/editor/X.cs", "Assets/Plugins/X.cs", "Assets/Plugins/Editor/X.cs"];
    let owners = |files: Files| paths.map(|path| files.index().owners[path].clone());
    let (csharp, editor) = ("Assembly-CSharp", "Assembly-CSharp-Editor");
    let game = || Files::new(&paths).game();
    assert_eq!(owners(game().json("Assets/All.asmref", json!({"reference": "Game"}))), ["Game", "Game", editor, csharp, editor]);
    // Older versions of Unity give these to `Game`, so what holds for `Game` holds for them too.
    let index = game().json("Assets/All.asmref", json!({"reference": "Game"})).index();
    let both = |role| BTreeSet::from([role, Role::Default, Role::Runtime]);
    assert_eq!([paths[1], paths[2], paths[3]].map(|path| index.roles[path].source.clone()), [[Role::Runtime].into(), both(Role::Editor), both(Role::Runtime)]);
    assert_eq!(owners(game().json("Assets/All.asmdef", json!({"name": "All"}))), ["All"; 5]);
    // The same for a file in `Plugins` and the folder `Editor` in it, unless an assembly has all of `Assets`.
    let plugins = || Files::new(&paths).json("Assets/Plugins/P.asmdef", json!({"name": "P"}));
    assert_eq!(owners(plugins()), [csharp, editor, editor, "P", editor]);
    assert_eq!(plugins().index().roles[paths[4]].source, both(Role::Editor));
    assert_eq!(owners(plugins().json("Assets/All.asmdef", json!({"name": "All"}))), ["All", "All", "All", "P", "P"]);
    // A file in the folder itself goes before the folder.
    let own = game().json("Assets/All.asmref", json!({"reference": "Game"})).json("Assets/editor/E.asmdef", json!({"name": "E"}));
    assert_eq!(owners(own)[2], "E");
}

const POLICY: &str = "schema = 1\n[layers.csharp]\nunity = true\n";

fn transition(base: &Files, new: &Files, rules: Vec<Rule>, commit: &str) -> (Vec<String>, Vec<String>) {
    let csharp = Csharp { unity: true, ..Csharp::default() };
    let cfg = Layers { csharp: Some(csharp), forbid: rules, ..Layers::default() };
    let differs = |path: &&String| base.raw.get(*path) != new.raw.get(*path);
    let changed = base.raw.keys().chain(new.raw.keys()).filter(differs).cloned().collect();
    let found = base.ask(&cfg, |base| new.ask(&cfg, |new| check(base, new, commit, &changed)));
    let (problems, notices) = found.unwrap();
    (problems.into_iter().map(|p| if p.expected.starts_with('#') { p.expected } else { p.rule }).collect(), notices)
}
/// The receipt that `check` asks for.
fn asked(base: &Files, new: &Files) -> String {
    let (problems, _) = transition(base, new, vec![], "c1");
    assert!(problems.len() == 1 && problems[0].starts_with("# goodfence-unity-transition-sha256="), "{problems:?}");
    problems[0].clone()
}
fn runtime() -> Files {
    group(json!({})).raw(CONFIG, POLICY)
}
fn editor() -> Files {
    group(json!({"includePlatforms": ["Editor"]})).raw(CONFIG, POLICY)
}
const MIXED: &str = "goodfence-policy-mixed";

#[test]
fn a_receipt_fits_one_change_against_one_commit() {
    let (base, new) = (runtime(), editor());
    let receipt = asked(&base, &new);
    let with = |line: &str| new.clone().raw(CONFIG, format!("{line}\n{POLICY}"));
    let (problems, notices) = transition(&base, &with(&receipt), vec![], "c1");
    assert_eq!(problems, [""; 0]);
    let line = |path: &str| format!("[OWNER REVIEW REQUIRED] Unity role loss '{path}' -> '{path}' source=('runtime',) destination=()");
    assert_eq!(notices, [MEMBER, DEF, REMOTE, REF].map(line));
    assert_eq!(transition(&base, &with(&format!("{receipt}\r")), vec![], "c1").0, [""; 0]);
    // The same line against another commit, with another change or in another place.
    assert_ne!(transition(&base, &with(&receipt), vec![], "c2").0, [""; 0]);
    let more = with(&receipt).json(DEF, json!({"name": "Game", "optionalUnityReferences": ["TestAssemblies"], "includePlatforms": ["Editor"]}));
    assert_eq!(transition(&base, &more, vec![], "c1").0, [""; 0], "the losses are the same");
    let fewer = with(&receipt).without(REMOTE);
    assert_ne!(transition(&base, &fewer, vec![], "c1").0, [""; 0]);
    assert_eq!(transition(&base, &new.clone().raw(CONFIG, format!("{POLICY}{receipt}\n")), vec![], "c1").0, std::slice::from_ref(&receipt));
    assert_eq!(transition(&base, &with(&receipt.to_uppercase()), vec![], "c1").0, std::slice::from_ref(&receipt));
    // It takes the place of the one before.
    let older = base.clone().raw(CONFIG, format!("# goodfence-unity-transition-sha256={}\n{POLICY}", "0".repeat(64)));
    assert_eq!(transition(&older, &with(&receipt), vec![], "c1").0, [""; 0]);
}

#[test]
fn a_loss_comes_alone() {
    let (base, new) = (runtime().raw("README.md", "a"), editor().raw("README.md", "a"));
    let receipt = asked(&base, &new);
    let new = new.raw(CONFIG, format!("{receipt}\n{POLICY}"));
    let rejects = |new: Files| transition(&base, &new, vec![], "c1").0 == [MIXED];
    assert!(!rejects(new.clone()));
    assert!(!rejects(new.clone().raw("Assets/x.png.meta", meta(GUID))));
    assert!(rejects(new.clone().raw("README.md", "b")));
    assert!(rejects(new.clone().raw("src/new.rs", "")));
    assert!(rejects(new.clone().raw(MEMBER, "class Other {}")));
    assert!(rejects(new.clone().raw(".goodfence/baseline.toml", "schema = 1")));
    assert!(rejects(new.clone().raw(CONFIG, format!("{receipt}\n{POLICY}# note\n"))));
    assert!(rejects(new.raw(CONFIG, format!("{receipt}\n{POLICY}external_namespaces = [\"A\"]\n"))));
}

#[test]
fn a_moved_script_keeps_its_name_in_the_receipt() {
    let to = "Assets/Editor/Code.cs";
    let base = Files::new(&["Assets/Code.cs"]).raw(CONFIG, POLICY);
    let same = base.raw["Assets/Code.cs"].clone();
    let moved = base.clone().without("Assets/Code.cs").raw(to, same.clone());
    let receipt = asked(&base, &moved);
    let (problems, notices) = transition(&base, &moved.clone().raw(CONFIG, format!("{receipt}\n{POLICY}")), vec![], "c1");
    assert_eq!(problems, [""; 0]);
    assert_eq!(notices, [format!("[OWNER REVIEW REQUIRED] Unity role loss 'Assets/Code.cs' -> '{to}' source=('runtime',) destination=()")]);
    // Two possible targets are no move, and other content is another file. The second one is said.
    assert_eq!(transition(&base, &moved.clone().raw("Assets/Editor/More.cs", same), vec![], "c1").0, [""; 0]);
    let (problems, notices) = transition(&base, &moved.raw(to, "class Rewritten { int All; }"), vec![], "c1");
    assert_eq!(problems, [""; 0]);
    assert_eq!(notices.len(), 1);
    assert!(notices[0].contains("'Assets/Code.cs' is gone") && notices[0].contains("source=('runtime',)"), "{notices:?}");
}

#[test]
fn what_nobody_guards_needs_no_receipt() {
    let quiet = |base: &Files, new: &Files| transition(base, new, vec![], "c1") == (vec![], vec![]);
    let base = runtime();
    assert!(quiet(&base, &base));
    assert!(quiet(&base, &base.clone().raw("Assets/New.cs", "")));
    assert!(quiet(&base, &base.clone().without(MEMBER)));
    assert!(quiet(&base, &group(json!({"references": ["New"]})).raw(CONFIG, POLICY)));
    // From the editor to runtime is a loss too: runtime code may not use what was a tool.
    assert!(!quiet(&editor(), &base));
    // A target that a package may have counts as everything, so its repair takes roles away.
    let packages = |files: &Files| files.clone().json(PACKAGES, json!({"dependencies": {"com.x": "1.0.0"}}));
    let (base, unknown) = (packages(&base), packages(&base.clone().json(REF, json!({"reference": "Missing"}))));
    assert_eq!(transition(&base, &unknown, vec![], "c1").0, [""; 0]);
    assert_eq!(transition(&unknown, &base, vec![], "c1").0.len(), 1);
}

#[test]
fn a_role_that_a_rule_names_is_guarded_too() {
    let base = Files::new(&[MEMBER]).raw(CONFIG, POLICY);
    let new = base.clone().json(DEF, json!({"name": "Game"}));
    let rule = |line: &str| -> Rule {
        toml::from_str(&format!("id = 'a'\nlangs = ['csharp']\nfrom = ['Assets/**']\nto = ['Assets/**']\nreason = 'r'\n{line}")).unwrap()
    };
    assert_eq!(transition(&base, &new, vec![rule("to_role = 'editor'")], "c1").0, [""; 0]);
    let lost = |line| transition(&base, &new, vec![rule(line)], "c1").0;
    let (from, to) = (lost("from_role = 'default'"), lost("to_role = 'default'"));
    assert!(from.len() == 1 && to.len() == 1 && from != to);
}

#[test]
fn broken_metadata_is_repaired_alone() {
    let broken = runtime().raw(DEF, "{").raw("README.md", "a");
    let fixed = runtime().raw("README.md", "a");
    assert_eq!(transition(&broken, &fixed, vec![], "c1"), (vec![], vec!["[OWNER REVIEW REQUIRED] isolated repair of invalid Unity metadata".into()]));
    assert_eq!(transition(&broken, &fixed.clone().raw("README.md", "b"), vec![], "c1").0, [MIXED]);
    assert_eq!(transition(&broken, &fixed.raw(CONFIG, format!("{POLICY}\n")), vec![], "c1").0, [MIXED]);
    assert_eq!(transition(&runtime(), &broken, vec![], "c1").0, ["goodfence-layer-input-integrity"]);
    let capitals = runtime().raw("Assets/O/O.ASMDEF", "{}");
    assert_eq!(transition(&capitals, &runtime().json("Assets/O/O.asmdef", json!({"name": "O"})), vec![], "c1").0, [""; 0]);
}

#[test]
fn a_file_that_cannot_be_read_is_no_finding() {
    struct Lost;
    impl Read for Lost {
        fn read(&self, _: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
            Err(crate::types::FenceError::new(ErrorKind::ConcurrentChurn, "changed-during-read", "changed"))
        }
    }
    let listing = Files::default().game().listing();
    let ctx = Ctx { files: &[], cfg: &Layers::default(), listing: &listing, read: &Lost, includes: &|_| true, unity: None };
    assert!(matches!(project::index(&ctx), Err(Stop::Refused(err)) if err.kind == ErrorKind::ConcurrentChurn));
    assert!(check(&ctx, &ctx, "c1", &BTreeSet::new()).is_err());
    let known: BTreeSet<_> = listing.files.keys().collect();
    assert_eq!(known.len(), 1);
}
