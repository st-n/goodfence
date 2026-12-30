//! One fuzz target per reader of the engine, and what each reader must hold.
mod checks;
mod known;
mod program;
mod steps;
mod trees;

use checks::{growth, line_ends, same_twice, sometimes, steady, text};
use goodfence_native::fuzz_surface::{self as engine, Answer, Packed, Repo};
use std::{cell::RefCell, collections::BTreeMap, path::PathBuf};

/// The same bytes as production code and as a test.
fn source(data: &[u8], production: &'static str, test: &'static str) {
    text(data, &move |d| engine::source(production, d));
    text(data, &move |d| engine::source(test, d));
}

fn scratch(name: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("goodfence-fuzz-{}", std::process::id()));
    // SAFETY: called before the first check, when this thread is the only one.
    unsafe { std::env::set_var("GOODFENCE_STATE_DIR", base.join("state")) };
    base.join(name)
}

const FILES: &[(&str, &str)] = &[
    ("src/a.py", "import b\n\ndef f(x):\n    return b.g(x)\n"),
    ("src/b.py", "def g(x):\n    return x\n"),
    ("tests/test_a.py", "def test_a():\n    assert f(1) == 1\n"),
    ("src/lib.rs", "pub mod n;\npub fn f(a: u8) -> u8 { n::g(a) }\n"),
    ("src/n.rs", "pub fn g(a: u8) -> u8 { a }\n#[test]\nfn t() { assert_eq!(g(1), 1); }\n"),
    ("Cargo.toml", "[package]\nname = \"a\"\n"),
    ("Cargo.lock", "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n"),
    ("web/a.ts", "import { b } from \"./b\";\nexport function f() { return b; }\n"),
    ("web/b.ts", "export const b = 1;\n"),
    ("web/a.test.ts", "test(\"a\", () => { expect(f()).toBe(1); });\n"),
    ("cs/A.cs", "namespace A;\nclass X { int F(int a) { return a; } }\n"),
    ("cpp/a.cpp", "#include \"a.h\"\nint f(int a) { return a; }\n"),
    ("cpp/a.h", "int f(int a);\n"),
    ("ios/A.swift", "func f(a: Int) -> Int { return a }\n"),
    ("kt/A.kt", "package a\nfun f(a: Int): Int { return a }\n"),
    ("gpu/a.wgsl", "fn f(a: f32) -> f32 { return a; }\n"),
    ("ci/run.sh", "#!/bin/bash\nset -e\npytest\n"),
    ("ci/run.ps1", "$ErrorActionPreference = 'Stop'\npytest\n"),
    ("Makefile", "test:\n\tpytest\n"),
    ("package.json", "{\"scripts\": {\"test\": \"jest\"}}\n"),
    (".github/workflows/ci.yml", "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n"),
    ("pyproject.toml", "[tool.ruff]\nline-length = 100\n"),
    ("web/tsconfig.json", "{\"compilerOptions\": {\"strict\": true}}\n"),
];
/// Files that only the fuzzer brings.
const EXTRA: &[&str] = &[
    ".gitignore",
    ".gitattributes",
    ".goodfence/config.toml",
    ".goodfence/baseline.toml",
    ".goodfence/variants.toml",
    ".goodfence/waivers.toml",
    "src/new.py",
    "sub/deep/.gitattributes",
];

thread_local! {
    static REPO: RefCell<Option<Repo>> = const { RefCell::new(None) };
}

fn with_repo<T>(files: &[(&str, &str)], work: impl FnOnce(&mut Repo) -> T) -> T {
    REPO.with_borrow_mut(|repo| work(repo.get_or_insert_with(|| Repo::new(&scratch("repo"), files))))
}

fn twice(read: impl Fn() -> Answer) {
    let first = read();
    assert!(first == read(), "two readings of the same files differ");
}

fn parts<const N: usize>(data: &[u8]) -> [&[u8]; N] {
    let mut rows = data.split(|b| *b == 0);
    std::array::from_fn(|_| rows.next().unwrap_or_default())
}

fn configuration(data: &[u8], path: &'static str, base: &'static str) {
    text(data, &move |d| engine::gate_config(path, base.as_bytes(), d));
}

fn base_of(path: &str) -> &'static str {
    FILES.iter().find(|f| f.0 == path).expect("a file of the tree").1
}

fn pack(data: &[u8]) {
    let Some((&mode, mut rest)) = data.split_first() else { return };
    let mut take = |n: usize| {
        let (head, tail) = rest.split_at(n.min(rest.len()));
        rest = tail;
        head
    };
    if mode & 1 == 1 {
        // Raw files: two lengths, then index, pack and the index over all packs.
        let len = |b: &[u8]| b.iter().fold(0usize, |n, v| n << 8 | usize::from(*v));
        let (a, b) = (len(take(2)), len(take(2)));
        let (index, body) = (take(a), take(b));
        let ids: Vec<_> = index.get(1032..).unwrap_or_default().chunks_exact(20).take(16).collect();
        let ids: Vec<_> = ids.into_iter().filter_map(engine::name).collect();
        with_repo(&[], |r| twice(|| r.packed(index, body, rest, &ids)));
        return;
    }
    let mut entries = Vec::new();
    while entries.len() < 24 {
        let &[tag, base, size] = take(3) else { break };
        let raw = take(size.into());
        entries.push(match tag & 7 {
            4 | 5 => Packed::Offset(base.into(), raw),
            6 | 7 => Packed::Reference(base.into(), raw),
            kind => Packed::Whole(kind, raw),
        });
    }
    with_repo(&[], |r| twice(|| r.pack(&entries)));
}

fn check(data: &[u8]) {
    let mut files = BTreeMap::new();
    for part in data.split(|b| *b == 0) {
        let Some((&pick, raw)) = part.split_first() else { continue };
        let names = FILES.iter().map(|f| f.0).chain(EXTRA.iter().copied());
        if let Some(path) = names.clone().nth(usize::from(pick) % names.count()) {
            files.insert(path.to_owned(), raw);
        }
    }
    with_repo(FILES, |r| {
        let first = r.check(&files);
        if sometimes(data, 0, 8) {
            assert!(first == r.check(&files), "two checks of the same tree differ");
        }
    });
}

pub fn run(target: &str, data: &[u8]) {
    match target {
        "python" => source(data, "src/a.py", "tests/test_a.py"),
        "rust" => source(data, "src/lib.rs", "tests/a.rs"),
        "c" => source(data, "src/a.c", "tests/a.c"),
        "cpp" => source(data, "src/a.cpp", "tests/a.cpp"),
        "csharp" => source(data, "src/A.cs", "tests/ATest.cs"),
        "swift" => source(data, "src/A.swift", "Tests/ATest.swift"),
        "kotlin" => source(data, "src/A.kt", "test/ATest.kt"),
        "javascript" => source(data, "src/a.js", "src/a.test.js"),
        "jsx" => source(data, "src/a.jsx", "src/a.test.jsx"),
        "typescript" => source(data, "src/a.ts", "src/a.test.ts"),
        "tsx" => source(data, "src/a.tsx", "src/a.test.tsx"),
        "wgsl" => source(data, "src/a.wgsl", "tests/a.wgsl"),
        "shell" => {
            let first = same_twice(data, &engine::shell_script);
            // Before a Windows line end a backslash quotes the carriage return, so the line goes on.
            if !data.windows(2).any(|w| w == b"\\\n") {
                line_ends(data, &first, &engine::shell_script);
            }
            growth(data, &engine::shell_script);
        }
        "powershell" => {
            text(data, &|d| engine::powershell_script("ci/run.ps1", d));
            text(data, &|d| engine::powershell_script("ci/run.psd1", d));
        }
        "toml" => {
            text(data, &engine::cargo_manifest);
            text(data, &|d| engine::cargo_lock(base_of("Cargo.lock").as_bytes(), d));
            configuration(data, "pyproject.toml", base_of("pyproject.toml"));
        }
        "yaml" => {
            same_twice(data, &engine::yaml);
            configuration(data, ".github/workflows/ci.yml", base_of(".github/workflows/ci.yml"));
        }
        "json" => {
            same_twice(data, &engine::package_scripts);
            configuration(data, "package.json", base_of("package.json"));
            configuration(data, "tsconfig.json", base_of("web/tsconfig.json"));
            for host in ["claude-code", "codex", "cursor", "antigravity"] {
                growth(data, &move |d| engine::host_settings(host, d));
                engine::host_settings(host, data);
            }
        }
        "makefile" => {
            configuration(data, "Makefile", base_of("Makefile"));
            configuration(data, "justfile", "test:\n    pytest\n");
        }
        "git_config" => with_repo(&[], |r| twice(|| r.config(data))),
        "git_index" => with_repo(&[], |r| twice(|| r.index(data))),
        "git_pack" => pack(data),
        "git_objects" => match data.split_first() {
            Some((k, body)) if *k < b'x' => with_repo(&[], |r| twice(|| r.loose(*k, body))),
            Some((_, body)) => with_repo(&[], |r| twice(|| r.loose_file(body))),
            None => {}
        },
        "git_refs" => {
            text(data, &engine::push_lines);
            let names = ["HEAD", "packed-refs", "refs/heads/main", "refs/remotes/origin/HEAD", "refs/tags/v1"];
            let files = parts::<5>(data);
            with_repo(&[], |r| {
                for (name, raw) in names.into_iter().zip(files) {
                    if raw.is_empty() { r.drop_git(name) } else { r.git(name, raw) }
                }
                twice(|| r.refs());
            });
        }
        "git_rules" => {
            let names = [".gitignore", ".gitattributes", "src/.gitignore", "src/.gitattributes"];
            let [exclude, attributes, files @ ..] = parts::<6>(data);
            with_repo(FILES, |r| {
                r.git("info/exclude", exclude);
                r.git("info/attributes", attributes);
                let files = names.into_iter().zip(files).filter(|f| !f.1.is_empty());
                let files = files.map(|(name, raw)| (name.to_owned(), raw)).collect();
                let first = r.check(&files);
                assert!(first == r.check(&files), "two checks of the same tree differ");
            });
        }
        "hook_payload" => steady(data, &engine::hook_payload),
        "policy" => {
            steady(data, &|d| engine::policy(parts::<4>(d)));
            engine::local_pin(data);
        }
        "junit" => steady(data, &engine::junit),
        "rules" => {
            let [own, target] = parts::<2>(data);
            steady(own, &|d| engine::rules(d, target));
        }
        "request" => {
            let file = scratch("request.json");
            steady(data, &|d| engine::request(&file, d));
        }
        "secrets" => steady(data, &engine::secrets),
        "git_merge" => {
            let [base, tip, head] = parts::<3>(data);
            twice(|| engine::merge(base, tip, head));
        }
        "lease" => with_repo(FILES, |r| twice(|| r.lease(data))),
        "cpp_import" => with_repo(trees::IMPORT, |r| {
            let mut files = trees::parse(data);
            files.retain(|path, _| !r.is_taken(path));
            let first = r.cpp_import(&files);
            assert!(first == r.cpp_import(&files), "two readings of the same tree differ");
        }),
        "unity_import" => with_repo(trees::UNITY, |r| {
            let mut files = trees::parse(data);
            files.retain(|path, _| !r.is_taken(path));
            let first = r.unity_import(&files);
            assert!(first == r.unity_import(&files), "two readings of the same tree differ");
        }),
        "migrate" => steady(data, &|d| with_repo(&[], |r| r.migrate(d))),
        "unity_change" => {
            let [base, new] = trees::sides(data);
            twice(|| engine::unity_change(&base, &new));
        }
        name if name.starts_with("layers_") => trees::layers(data),
        "formatting" => program::check(data),
        "check" => check(data),
        "known" => known::check(data),
        other => panic!("no reader for `{other}`"),
    }
}
