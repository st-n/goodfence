//! Ten times the files may cost thirteen times the work, not a hundred times. The work is the count of instructions,
//! because a clock also measures the other programs.

use crate::corpus::{self, Scratch};
use crate::verdict::Verdict;
use std::fmt::Write as _;
use std::path::Path;

const FILES: [usize; 2] = [10_000, 100_000];
const MOST: u64 = 13;

/// A path and a text for the file `i`, which uses the file `to`. Every file is two folders deep.
fn file(lang: &str, i: usize, to: &str) -> (String, String) {
    let path = |ext: &str| format!("src/d{}/m{i}.{ext}", i / 100);
    let (dots, colons) = (to.replace('/', "."), to.replace('/', "::"));
    match lang {
        "python" => (path("py"), format!("import {dots}\n\ndef f(a):\n    return a + {i}\n")),
        "csharp" => {
            let class = format!("class C {{ int F(int a) {{ return a + {dots}.C.F({i}); }} }}");
            (path("cs"), format!("namespace src.d{}.m{i} {{ {class} }}\n", i / 100))
        }
        "jsts" => {
            let function = format!("export function f(a: number) {{ return a + {i}; }}");
            (path("ts"), format!("import {{ f }} from \"../../{to}\";\n{function}\n"))
        }
        "cpp" => (path("h"), format!("#include \"../../{to}.h\"\ninline int f(int a) {{ return a + {i}; }}\n")),
        "wgsl" => (path("wgsl"), format!("import package::{colons}::f;\nfn f(a: i32) -> i32 {{ return a + {i}; }}\n")),
        "hlsl" => (path("hlsl"), format!("#include \"../../{to}.hlsl\"\nfloat f(float a) {{ return a + {i}; }}\n")),
        _ => {
            let function = format!("float f(float a) {{ return a + {i}.0; }}");
            (path("gdshaderinc"), format!("#include \"../../{to}.gdshaderinc\"\n{function}\n"))
        }
    }
}

fn policy(lang: &str) -> String {
    let settings = match lang {
        "cpp" => "[layers.cpp]\ninclude_roots = []\n",
        "hlsl" => "[layers.hlsl]\n",
        _ => "",
    };
    format!(
        "schema = 1\nmode = \"team\"\nlanguages = [\"{lang}\"]\n[[layers.forbid]]\nid = \"guard\"\nlangs = [\"{lang}\"]\n\
         from = [\"src/**\"]\nto = [\"secret/**\"]\nreason = \"Nobody may ask for it.\"\n{settings}"
    )
}

/// The input of `git fast-import`: `count` files on `main`, and on `topic` one more that breaks the rule.
fn history(lang: &str, count: usize) -> Vec<u8> {
    let mut out = String::new();
    let mut commit = |mark: usize, branch: &str, files: &mut dyn Iterator<Item = (String, String)>| {
        let from = if mark > 1 { "from :1\n" } else { "" };
        let who = "committer Dev <dev@example.com> 1700000000 +0000";
        write!(out, "commit refs/heads/{branch}\nmark :{mark}\n{who}\ndata 0\n{from}").unwrap();
        for (path, text) in files {
            write!(out, "M 100644 inline {path}\ndata {}\n{text}\n", text.len()).unwrap();
        }
    };
    let near = |i: usize| format!("src/d{}/m{i}", i / 100);
    let (forbidden, baseline) = (file(lang, count, "secret/key"), "schema = 1\ndetector = \"goodfence/2\"\n");
    let secret = file(lang, 0, "src/d0/m1");
    let secret = (secret.0.replace("src/d0/m0", "secret/key"), secret.1.replace("src.d0.m0", "secret.key"));
    let fixed = [("config", policy(lang)), ("baseline", baseline.to_owned())];
    let fixed = fixed.map(|(name, text)| (format!(".goodfence/{name}.toml"), text)).into_iter().chain([secret]);
    commit(1, "main", &mut fixed.chain((0..count).map(|i| file(lang, i, &near(i.saturating_sub(1))))));
    commit(2, "topic", &mut std::iter::once(forbidden));
    out.into_bytes()
}

fn git(repo: &Path, args: &[&str], input: &[u8]) {
    let out = corpus::run(&["git"], args, repo, Vec::new(), input);
    assert!(out.exit_code == Some(0), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// The instructions of one check, or why there is no number.
fn instructions(repo: &Path, engine: &[String]) -> Result<u64, String> {
    let mut perf = vec!["perf", "stat", "-x,", "-e", "instructions:u", "--"];
    perf.extend(engine.iter().map(String::as_str));
    let out = corpus::run(&perf, &["check", "--ci", "--target", "main", "--json"], repo, Vec::new(), b"");
    let (answer, counted) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    // A program that gives up, or that finds the target of no import, is fast.
    let found = |rule: &str| answer.matches(&format!("\"goodfence-{rule}\"")).count();
    if out.exit_code != Some(1) || found("layer-forbidden") != 1 || found("layer-unresolved") != 0 {
        let why = counted.lines().next().unwrap_or("");
        return Err(format!("not the one forbidden import: exit {:?} {why}", out.exit_code));
    }
    let line = counted.lines().find(|line| line.contains("instructions")).unwrap_or("no line");
    let count = line.split(',').next().and_then(|n| n.parse().ok());
    count.ok_or_else(|| format!("`perf` counts no instructions here: {line}"))
}

fn judge(name: &str, counts: [Result<u64, String>; 2]) -> Verdict {
    let mut verdict = Verdict::default();
    match counts {
        [Ok(few), Ok(many)] => {
            println!("scale {name}: {few} instructions, then {many}: {:.1} times", many as f64 / few as f64);
            if many <= few * MOST {
                verdict.good();
            } else {
                let times = many / few.max(1);
                verdict.red(format!("{name}: ten times the files, {times} times the instructions, {MOST} are the limit"));
            }
        }
        [few, many] => {
            let faults = [few, many].into_iter().filter_map(Result::err);
            faults.for_each(|why| verdict.open(format!("{name}: {why}")));
        }
    }
    verdict
}

/// Every object as a whole, so that only the work on the files counts.
const WHOLE: &[&str] = &["--depth=0"];

/// Whether most objects are stored as the difference to another one.
fn has_differences(repo: &Path) -> bool {
    let folder = repo.join(".git/objects/pack");
    let packs = std::fs::read_dir(folder).expect("a pack").map(|entry| entry.expect("an entry").path());
    let index = packs.into_iter().find(|path| path.extension().is_some_and(|ext| ext == "idx")).expect("an index");
    let out = corpus::run(&["git", "verify-pack", "-s"], &[&*index.to_string_lossy()], repo, Vec::new(), b"");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let count = |line: &str| line.split_whitespace().rev().nth(1).and_then(|n| n.parse::<usize>().ok()).unwrap_or(0);
    let (whole, chains): (Vec<&str>, Vec<&str>) = text.lines().partition(|line| line.starts_with("non delta"));
    chains.into_iter().map(count).sum::<usize>() > whole.into_iter().map(count).sum()
}

/// `packing` says how Git stores the files.
fn measure(lang: &str, name: &str, packing: &[&str]) -> Verdict {
    if cfg!(debug_assertions) {
        let mut verdict = Verdict::default();
        verdict.open(format!("{name}: count the instructions of the program that is shipped: `cargo test --release`"));
        return verdict;
    }
    let (scratch, engine) = (Scratch::new(&format!("scale-{}", name.replace(' ', "-"))), corpus::engine());
    judge(name, FILES.map(|count| {
        let repo = scratch.0.join(count.to_string());
        std::fs::create_dir_all(&repo).expect("create folder");
        git(&repo, &["init", "-q", "-b", "main"], b"");
        git(&repo, &[&["fast-import", "--quiet"], packing].concat(), &history(lang, count));
        if packing != WHOLE && !has_differences(&repo) {
            return Err("Git stored whole objects".into());
        }
        git(&repo, &["symbolic-ref", "HEAD", "refs/heads/topic"], b"");
        git(&repo, &["read-tree", "HEAD"], b"");
        instructions(&repo, &engine)
    }))
}

#[test]
#[ignore = "reproducer: cargo test --release --test proof -- --ignored scale (needs `perf` and a processor that counts)"]
fn scale_of_every_language() {
    corpus::each(&corpus::languages(), |lang| measure(lang, lang, WHOLE)).into_iter().collect::<Verdict>().settle("scale");
}

/// Git stores most objects of a large repository as differences to others.
#[test]
#[ignore = "reproducer: cargo test --release --test proof -- --ignored scale (needs `perf` and a processor that counts)"]
fn scale_of_packed_differences() {
    measure("jsts", "packed differences", &["--depth=50"]).settle("scale of a pack");
}

#[test]
fn scale_notices_a_square_and_a_refusal() {
    assert!(judge("linear", [Ok(1_000), Ok(10_000)]).is_proven());
    assert!(!judge("square", [Ok(1_000), Ok(100_000)]).red.is_empty());
    assert!(!judge("gives up", [Ok(1_000), Err("exit 2".into())]).is_proven());
}
