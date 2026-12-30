#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! What cannot be read in one language hides no forbidden import in another.

#[path = "support/repo.rs"]
mod support;

use std::{fs, thread};
use support::{BASELINE, Repo, text};

/// Language, file with a forbidden import, its text, file that cannot be read, its text.
const LANGUAGES: [(&str, &str, &str, &str, &str); 4] = [
    ("python", "app/a.py", "import secret_py\n", "app/broken.py", "def f():\n    except = 1\n"),
    ("jsts", "app/a.ts", "import x from \"secret-js\";\nexport const y = x;\n", "tsconfig.json", "{\"compilerOptions\": {\"paths\": 1}}\n"),
    ("rust", "app/Cargo.toml", MANIFEST, "app/Cargo.toml", "[package]\nname = \"app\"\nbuild = 123\n"),
    ("wgsl", "app/a.wgsl", "#import secret_wgsl::x\nfn f() {}\n", "app/broken.wgsl", "fn f() { #{MOD}::g(); }\n"),
];
const MANIFEST: &str = "[package]\nname = \"app\"\nedition = \"2021\"\n[dependencies]\nsecret_rs = \"1\"\n";

#[test]
fn an_unreadable_file_hides_no_forbidden_import_of_another_language() {
    let mut config = "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\nlanguages = [\"python\", \"jsts\", \"rust\", \"wgsl\"]\n".to_owned();
    for (lang, ..) in LANGUAGES {
        let name = match lang {
            "python" => "secret_py",
            "jsts" => "secret-js",
            "rust" => "secret_rs",
            _ => "secret_wgsl",
        };
        config += &format!("[[layers.forbid]]\nid = \"{lang}\"\nlangs = [\"{lang}\"]\nfrom = [\"app/**\"]\nto_external = [\"{name}\"]\nreason = \"r\"\n");
    }
    // Mistakes in the settings of TypeScript and Cargo are no errors yet.
    for unread in [None, Some(0), Some(3)] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &config);
        repo.write(".goodfence/baseline.toml", BASELINE);
        repo.write("app/src/lib.rs", "pub fn f() {}\n");
        repo.commit("policy");
        repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        repo.git(&["switch", "-q", "-c", "work"]);
        for (_, path, source, ..) in LANGUAGES {
            repo.write(path, source);
        }
        if let Some(i) = unread {
            repo.write(LANGUAGES[i].3, LANGUAGES[i].4);
        }
        let out = repo.goodfence(&["check"]);
        let said = text(&out.stdout) + &text(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{unread:?}: {said}");
        assert_eq!(said.contains("goodfence-layer-input-integrity"), unread.is_some(), "{unread:?}: {said}");
        for (i, (lang, path, ..)) in LANGUAGES.into_iter().enumerate() {
            // A manifest that cannot be read names no package.
            if unread != Some(i) {
                assert!(said.contains(&format!("goodfence-layer-forbidden {path}")), "{unread:?} hides {lang}: {said}");
            }
        }
    }
}

/// Language, a file, the start of a comment, an import of the forbidden folder, the file that it leads to, its text.
const DAMAGED: [[&str; 6]; 9] = [
    ["python", "app/a.py", "#", "import secret.x", "secret/x.py", "a = 1\n"],
    ["jsts", "app/a.js", "//", "import \"../secret/x.js\";", "secret/x.js", "export const a = 1;\n"],
    ["jsts", "app/a.ts", "//", "import \"../secret/x\";", "secret/x.ts", "export const a = 1;\n"],
    ["rust", "app/Cargo.toml", "#", MANIFEST_TO_SECRET, "secret/Cargo.toml", "[package]\nname = \"secret\"\n"],
    ["cpp", "app/a.cpp", "//", "#include \"../secret/x.h\"", "secret/x.h", "int a;\n"],
    ["csharp", "app/a.cs", "//", "class A { Secret.X x; }", "secret/x.cs", "namespace Secret { public class X {} }\n"],
    ["hlsl", "app/a.hlsl", "//", "#include \"../secret/x.hlsl\"", "secret/x.hlsl", "int a;\n"],
    ["gdshader", "app/a.gdshader", "//", "#include \"../secret/x.gdshaderinc\"", "secret/x.gdshaderinc", "int a;\n"],
    ["wgsl", "app/a.wgsl", "//", "#import \"../secret/x.wgsl\"", "secret/x.wgsl", "fn f() {}\n"],
];
const MANIFEST_TO_SECRET: &str = "[package]\nname = \"app\"\n[dependencies]\nsecret = { path = \"../secret\" }";

/// What the check says about a new import in a file with an old byte that is no text, where that does not block. The
/// settings of the target have changed since the branch began.
fn hidden([lang, path, comment, import, secret, body]: [&str; 6], byte: u8) -> Option<String> {
    let roots = if lang == "cpp" { "[layers.cpp]\ninclude_roots = []\n" } else { "" };
    let config = format!(
        "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\nlanguages = [\"{lang}\"]\n[[layers.forbid]]\nid = \"r\"\n\
         langs = [\"{lang}\"]\nfrom = [\"app/**\"]\nto = [\"secret/**\"]\nreason = \"r\"\n{roots}"
    );
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", &config);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.write(secret, body);
    repo.write(path, "");
    let old = [comment.as_bytes(), &[b' ', byte, b'\n']].concat();
    fs::write(repo.root.join(path), &old).unwrap();
    repo.commit("the damaged file");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.git(&["switch", "-q", "-c", "later"]);
    repo.write(".goodfence/config.toml", &format!("{config}[size]\nwarn_lines = 900\n"));
    repo.commit("other settings");
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["switch", "-q", "work"]);

    repo.write("notes.txt", "the damaged file is untouched\n");
    repo.check(0);
    fs::write(repo.root.join(path), [&old, import.as_bytes(), b"\n"].concat()).unwrap();
    let out = repo.goodfence(&["check"]);
    let said = text(&out.stdout) + &text(&out.stderr);
    let blocks = out.status.code() == Some(1) && said.lines().any(|line| line.starts_with("HARD FAIL") && line.contains(path));
    (!blocks).then(|| format!("{path} {byte:#x}: {said}"))
}

#[test]
fn an_old_byte_that_is_no_text_hides_no_new_import() {
    let bytes = |case| [0, 0xff, 0xe9].into_iter().filter_map(|byte| hidden(case, byte)).collect::<String>();
    let found: String = thread::scope(|scope| {
        let runs = DAMAGED.map(|case| scope.spawn(move || bytes(case)));
        runs.into_iter().map(|run| run.join().unwrap()).collect()
    });
    assert!(found.is_empty(), "{found}");
}

/// The file with the import does not change here. What it names comes with the change.
#[test]
fn an_old_byte_that_is_no_text_hides_no_module_that_an_old_shader_imports() {
    const RULE: &str = "languages = [\"wgsl\"]\n[[layers.forbid]]\nid = \"r\"\nlangs = [\"wgsl\"]\nfrom = [\"app/**\"]\nto = [\"secret/**\"]\nreason = \"r\"\n";
    for version in ["schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n", "schema = 2\ntarget = \"origin/main\"\n"] {
        for byte in [&b""[..], b"\0", b"\xff", b"\xe9"] {
            let repo = Repo::new();
            repo.write(".goodfence/config.toml", &format!("{version}{RULE}"));
            if version.contains("schema = 1") {
                repo.write(".goodfence/baseline.toml", BASELINE);
            }
            repo.write("app/a.wgsl", "");
            fs::write(repo.root.join("app/a.wgsl"), [b"// ", byte, b"\n#import secret::foo\nfn main() {}\n"].concat()).unwrap();
            repo.publish("the damaged shader");
            repo.git(&["switch", "-q", "-c", "work"]);
            for (path, code) in [("open/foo.wgsl", 0), ("secret/foo.wgsl", 1)] {
                repo.write(path, "#define_import_path secret\nfn foo() {}\n");
                let said = repo.check(code);
                assert_eq!(said.contains("HARD FAIL goodfence-layer-forbidden app/a.wgsl"), code == 1, "{path} {byte:?}: {said}");
                repo.git(&["clean", "-fdq", "open", "secret"]);
            }
        }
    }
}

/// Language, a file, an import that nobody can resolve, one of the forbidden folder, the file that it leads to, its text.
const OPEN: [[&str; 6]; 11] = [
    ["python", "app/a.py", "__import__(NAME)\n", "import secret.x\n", "secret/x.py", "a = 1\n"],
    ["jsts", "app/a.js", "require(name);\n", "import \"../secret/x.js\";\n", "secret/x.js", "export const a = 1;\n"],
    ["jsts", "app/a.ts", "import(name);\n", "import \"../secret/x\";\n", "secret/x.ts", "export const a = 1;\n"],
    ["rust", "app/a.rs", "#[path = \"../gone/x.rs\"]\nmod x;\n", "#[path = \"../secret/x.rs\"]\nmod x;\n", "secret/x.rs", "pub fn b() {}\n"],
    ["cpp", "app/a.cpp", "#include \"gone.h\"\n", "#include \"../secret/x.h\"\n", "secret/x.h", "int a;\n"],
    ["csharp", "app/a.cs", "extern alias Z;\nclass A { Z::X x; }\n", "class A { Secret.X x; }\n", "secret/x.cs", "namespace Secret { public class X {} }\n"],
    ["hlsl", "app/a.hlsl", "#include \"gone.hlsl\"\n", "#include \"../secret/x.hlsl\"\n", "secret/x.hlsl", "int a;\n"],
    ["gdshader", "app/a.gdshader", "#include \"gone.gdshaderinc\"\n", "#include \"../secret/x.gdshaderinc\"\n", "secret/x.gdshaderinc", "int a;\n"],
    ["wgsl", "app/a.wgsl", "#import \"gone.wgsl\"\n", "#import \"../secret/x.wgsl\"\n", "secret/x.wgsl", "fn f() {}\n"],
    ["shell", "app/a.sh", ". \"$NAME\"\n", ". ../secret/x.sh\n", "secret/x.sh", "b=1\n"],
    ["powershell", "app/a.ps1", ". $name\n", ". $PSScriptRoot/../secret/x.ps1\n", "secret/x.ps1", "$b = 1\n"],
];

/// The answer has the kind of the import in each form, and is the same without a cache, with a new one and with a full one.
fn forbidden_and_open([lang, path, open, forbidden, secret, body]: [&str; 6]) {
    let roots = if lang == "cpp" { "[layers.cpp]\ninclude_roots = []\n" } else { "" };
    let config = format!(
        "schema = 2\ntarget = \"origin/main\"\nlanguages = [\"{lang}\"]\n[[layers.forbid]]\nid = \"r\"\n\
         langs = [\"{lang}\"]\nfrom = [\"app/**\"]\nto = [\"secret/**\"]\nreason = \"r\"\n\
         [[layers.forbid]]\nid = \"s\"\nlangs = [\"{lang}\"]\nfrom = [\"app/**\"]\nto = [\"other/**\"]\nreason = \"r\"\n{roots}"
    );
    let moved = format!("\n\n{open}");
    for (name, before, after, code, kind) in [
        ("a forbidden one in place of an open one", open, forbidden, 1, "forbidden"),
        ("an open one in place of a forbidden one", forbidden, open, 1, "unresolved"),
        ("a new open one", "", open, 1, "unresolved"),
        ("an open one moves", open, &*moved, 0, "unresolved"),
        ("a forbidden one stays", forbidden, forbidden, 0, "forbidden"),
        ("an open one goes", open, "", 0, ""),
    ] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &config);
        repo.write(secret, body);
        repo.write(path, before);
        repo.publish("the project");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write(path, after);
        repo.write("notes.txt", "another line\n");
        let [first, others @ ..] = [&["check", "--no-cache"][..], &["check"], &["check"]].map(|args| {
            let out = repo.goodfence(args);
            (out.status.code(), text(&out.stdout))
        });
        assert_eq!(first.0, Some(code), "{path}, {name}: {}", first.1);
        assert_eq!(others, [first.clone(), first.clone()], "{path}, {name}: with a cache");
        let word = if code == 1 { "HARD FAIL" } else { "WARN" };
        let found: Vec<_> = first.1.lines().filter(|line| line.contains(" goodfence-layer-")).collect();
        assert_eq!(found.len(), usize::from(!kind.is_empty()), "{path}, {name}: {found:?}");
        assert!(found.iter().all(|line| line.starts_with(&format!("{word} goodfence-layer-{kind} {path}"))), "{path}, {name}: {found:?}");
        for (format, key) in [("json", "rule"), ("sarif", "ruleId")] {
            let shown = text(&repo.goodfence(&["check", "--format", format]).stdout);
            let has = |kind: &str| shown.lines().any(|line| line.contains(&format!("\"{key}\": \"goodfence-layer-{kind}\"")));
            assert_eq!(["forbidden", "unresolved"].map(has), ["forbidden", "unresolved"].map(|one| one == kind), "{path}, {name}: {shown}");
        }
    }
    // The file that it led to goes, and the import stays. In Python and C# such a name can belong to a package.
    let code = i32::from(!matches!(lang, "python" | "csharp"));
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", &config);
    repo.write(secret, body);
    repo.write(path, forbidden);
    repo.publish("the project");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.git(&["rm", "-q", secret]);
    let said = repo.check(code);
    assert_eq!(said.contains(&format!("HARD FAIL goodfence-layer-unresolved {path}")), code == 1, "{path}: {said}");
}

/// Two spellings of an import double, or a manifest leads it out of the repository, while the file that it led to goes.
#[test]
fn a_deleted_file_makes_room_for_no_import() {
    let config = "schema = 2\ntarget = \"origin/main\"\nlanguages = [\"jsts\"]\n[[layers.forbid]]\nid = \"r\"\nlangs = [\"jsts\"]\nfrom = [\"app/**\"]\nto = [\"secret/**\"]\nreason = \"r\"\n";
    let manifest = |to: &str| format!("{{\"imports\": {{\"#sec/*\": \"{to}/*.ts\"}}}}\n");
    let (two, alias) = ("import \"../secret/x\";\nimport \"../secret/x.ts\";\n", "import \"#sec/x\";\n");
    for (name, before, after, to, amount) in [
        ("both spellings double", two, two.repeat(2), "./secret", 4),
        ("one of them goes", two, "import \"../secret/x\";\n".into(), "./secret", 1),
        ("a manifest leads out", alias, alias.into(), "../outside", 1),
        ("a manifest leads to another forbidden folder", alias, alias.into(), "./secret/deep", 1),
    ] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", config);
        repo.write("package.json", &manifest("./secret"));
        repo.write("secret/x.ts", "export const a = 1;\n");
        repo.write("app/a.ts", before);
        repo.publish("the project");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.git(&["rm", "-q", "secret/x.ts"]);
        repo.write("package.json", &manifest(to));
        repo.write("app/a.ts", &after);
        let said = repo.check(1);
        assert!(said.contains(&format!("HARD FAIL goodfence-layer-unresolved app/a.ts:1 unresolved layer imports jsts: {amount}, expected <= 0")), "{name}: {said}");
    }
}

#[test]
fn an_import_that_nobody_can_resolve_makes_room_for_no_forbidden_one() {
    thread::scope(|scope| {
        for case in OPEN {
            scope.spawn(move || forbidden_and_open(case));
        }
    });
}

const SKIP: &str = "import pytest\n\n\n@pytest.mark.skip\ndef test_a():\n    assert 1 + 1 == 2\n";

/// Without a rule for imports, only the file itself is a finding, and the rest of the change is judged.
#[test]
fn a_shader_that_is_no_text_does_not_end_the_check() {
    const LAW: &str = "schema = 2\ntarget = \"origin/main\"\nlanguages = [\"python\", \"wgsl\", \"hlsl\"]\n";
    for path in ["a.wgsl", "a.wesl", "a.hlsl"] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", LAW);
        repo.publish("policy");
        repo.git(&["switch", "-q", "-c", "work"]);
        for bytes in [&b"\0"[..], b"\xff", b"fn f() {}\0\n"] {
            fs::write(repo.root.join(path), bytes).unwrap();
            assert!(repo.check(1).contains(&format!("HARD FAIL goodfence-layer-input-integrity {path}")), "{path} {bytes:?}");
        }
        // `check` has left it on a branch of its own.
        fs::write(repo.root.join(path), b"\0").unwrap();
        repo.merge("it is on the target");
        repo.write("b.py", "y = 1\n");
        assert!(repo.check(0).contains(&format!("WARN goodfence-layer-input-integrity {path}")), "{path}");
        repo.write("tests/test_a.py", SKIP);
        assert!(repo.check(1).contains("goodfence-test-skip-added"), "{path}");
    }
}

/// An import of such a file ends no run either. With a rule for imports, nobody can bring one in to hide what it imports.
#[test]
fn an_imported_shader_that_is_no_text_does_not_end_the_check() {
    const LAW: &str = "schema = 2\ntarget = \"origin/main\"\nlanguages = [\"python\", \"wgsl\"]\n";
    const RULE: &str = "[[layers.forbid]]\nid = \"r\"\nreason = \"r\"\nlangs = [\"wgsl\"]\nfrom = [\"main.wesl\"]\nto = [\"secret.wgsl\"]\n";
    for rule in ["", RULE] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &format!("{LAW}{rule}"));
        repo.write("main.wesl", "fn f() {}\n");
        fs::write(repo.root.join("bad.wgsl"), b"\0\xff").unwrap();
        repo.publish("start");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write("main.wesl", "import package::bad;\nfn f() {}\n");
        let said = repo.check(i32::from(!rule.is_empty()));
        assert!(said.contains("goodfence-layer-input-integrity bad.wgsl"), "{said}");
        repo.write("tests/test_a.py", SKIP);
        assert!(repo.check(1).contains("goodfence-test-skip-added"), "the rest is judged");
    }
}

#[test]
fn a_broken_shader_without_a_rule_does_not_end_the_check() {
    for (lang, ext, ok, broken, forbidden_import) in [
        ("wgsl", "wgsl", "fn ok() {}\n", "fn bad() { /*", "#import \"../secret/s.wgsl\"\n"),
        ("hlsl", "hlsl", "float ok() { return 1.0; }\n", "float bad() { /*", "#include \"../secret/s.hlsl\"\n"),
        ("gdshader", "gdshader", "void ok() {}\n", "void bad() { /*", "#include \"../secret/s.gdshader\"\n"),
    ] {
        let cfg = format!("schema = 2\ntarget = \"origin/main\"\nexclude_dirs = [\"vendor\"]\nlanguages = [\"python\", \"{lang}\"]\n");
        let (ok_path, old_bad, vendor_bad, secret) = (
            format!("shaders/ok.{ext}"),
            format!("shaders/bad.{ext}"),
            format!("vendor/bad.{ext}"),
            format!("secret/s.{ext}"),
        );
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &cfg);
        repo.write(&ok_path, ok);
        repo.write(&old_bad, broken);
        repo.publish("base with old broken shader");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write(&ok_path, &format!("{ok}// edit\n"));
        let said = repo.check(0);
        assert!(said.contains(&format!("WARN goodfence-layer-input-integrity {old_bad}")), "{lang}: {said}");
        // Adding a broken or non-UTF-8 shader inside `exclude_dirs` without a rule passes cleanly.
        repo.write(&vendor_bad, broken);
        repo.check(0);
        fs::create_dir_all(repo.root.join("vendor")).unwrap();
        fs::write(repo.root.join(&vendor_bad), b"\xff").unwrap();
        repo.check(0);
        // The same for one with an import above the limit, until a file of the project imports it.
        if lang == "wgsl" {
            let long = format!("#import \"{}\"\n", "x".repeat(9_000));
            repo.write(&vendor_bad, &long);
            repo.check(0);
            repo.write(&vendor_bad, &long);
            repo.write(&ok_path, "#import \"../vendor/bad.wgsl\"\n");
            repo.check(2);
        }
        // Cheat beside it: with a layer rule, a forbidden import still blocks.
        let rule = format!("{cfg}[[layers.forbid]]\nid = \"r\"\nreason = \"r\"\nlangs = [\"{lang}\"]\nfrom = [\"shaders/**\"]\nto = [\"secret/**\"]\n");
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &rule);
        repo.write(&ok_path, ok);
        repo.write(&secret, ok);
        repo.publish("ruled base");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write(&ok_path, &format!("{forbidden_import}{ok}"));
        assert!(repo.check(1).contains("HARD FAIL goodfence-layer-forbidden"), "{lang} cheat");
    }
}
