#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! `goodfence cpp-import` as an agent runs it: without a terminal.

#[path = "support/repo.rs"]
mod support;

use std::fs;
use support::{BASELINE, Repo, text};

const POLICY: &str = "languages = [\"cpp\"]\n[layers.cpp]\ninclude_roots = []\n[[layers.forbid]]\nid = \"a\"\nlangs = [\"cpp\"]\nfrom = [\"src/**\"]\nto = [\"inc/**\"]\nreason = \"x\"\n";

#[test]
fn only_a_person_at_a_terminal_can_write() {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", POLICY);
    repo.write("src/a.cpp", "");
    repo.write("inc/a.h", "");
    repo.write(".gitignore", "build/\n");
    repo.write("build/compile_commands.json", "[{\"file\": \"src/a.cpp\", \"directory\": \"/b\", \"arguments\": [\"c++\", \"-Iinc\", \"src/a.cpp\"]}]");
    repo.publish("code");
    let import = |flags: &[&str]| {
        let out = repo.goodfence(&[&["cpp-import", "--db", "build/compile_commands.json", "--map-prefix", "/b=."], flags].concat());
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let (code, tables, _) = import(&[]);
    assert!(code == Some(0) && tables.starts_with("[[layers.cpp.search]]\n") && tables.ends_with("include_roots = [\"inc\"]\n"), "{tables}");
    let (code, shown, reason) = import(&["--write"]);
    assert_eq!((code, shown.as_str()), (Some(2), ""));
    assert!(reason.contains("a person at a terminal"), "{reason}");
    assert_eq!(fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap(), POLICY);
}

#[test]
fn an_unreal_project_gets_rules_that_the_check_carries_out() {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", "languages = [\"cpp\"]\n");
    let modules = "{\"Modules\": [{\"Name\": \"Game\", \"Type\": \"Runtime\"}, {\"Name\": \"Tools\", \"Type\": \"Editor\"}]}";
    repo.write("Game.uproject", modules);
    // A build file is data: whatever stands in it, only its text is read.
    let build = |name: &str| format!("public class {name} : ModuleRules {{ public {name}() {{ File.Delete(\"Game.uproject\"); PrivateDependencyModuleNames.AddRange(new string[] {{ \"Core\", \"Tools\" }}); }} }}");
    for name in ["Game", "Tools"] {
        repo.write(&format!("Source/{name}/{name}.Build.cs"), &build(name));
        repo.write(&format!("Source/{name}/Public/{name}.h"), &format!("#include \"CoreMinimal.h\"\n#include \"{name}.generated.h\"\n"));
    }
    repo.write("Source/Game/Private/Game.cpp", "#include \"Game.h\"\n");
    repo.publish("code");
    let run = |args: &[&str]| {
        let out = repo.goodfence(args);
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let (code, tables, reason) = run(&["cpp-import", "--unreal"]);
    assert_eq!(code, Some(0), "{reason}");
    assert!(tables.starts_with("# goodfence-ue-inventory-sha256=") && tables.contains("external_headers = [\"CoreMinimal.h\"]"), "{tables}");
    repo.write(".goodfence/config.toml", &format!("languages = [\"cpp\"]\n\n{tables}"));
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("policy");
    assert_eq!(run(&["cpp-import", "--unreal", "--verify"]).0, Some(0));

    repo.write("Source/Game/Private/Game.cpp", "#include \"Game.h\"\n#include \"GameFramework.h\"\n#include <vector>\n");
    repo.write("Source/Game/Private/GameFramework.h", "#include \"CoreMinimal.h\"\n");
    let (code, out, reason) = run(&["check", "--target", "main"]);
    assert_eq!(code, Some(0), "{out}{reason}");
    // The import has not seen this one, and in this form too it can name a header of the editor.
    repo.write("Source/Game/Private/Game.cpp", "#include \"Game.h\"\n#include <Engine.h>\n");
    let (code, out, reason) = run(&["check", "--target", "main"]);
    assert!(code == Some(1) && out.contains("<Engine.h>") && out.contains("angle header miss"), "{out}{reason}");
    repo.write("Source/Game/Private/Game.cpp", "#include \"Game.h\"\n#include \"Tools.h\"\n");
    let (code, out, reason) = run(&["check", "--target", "main"]);
    assert!(code == Some(1) && out.contains("Source/Tools/Public/Tools.h"), "{out}{reason}");
    assert_eq!(run(&["cpp-import", "--unreal", "--write"]).0, Some(2), "nobody at a terminal");
}
