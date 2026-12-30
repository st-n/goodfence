use super::*;
use crate::{
    authority::{DiffLines, FILES, compare, compare_with_added, rekey},
    custody::paths::{fold_key, matches_posix_glob, matches_security_glob},
    facts_types::{BodyFact, DirectiveFact, ImportFact},
    graph::{
        Package,
        clones::{Family, Statement, verify_ids},
        family_id,
    },
};
use serde_json::Value;
use std::{collections::BTreeSet, fs, path::PathBuf};

fn vectors() -> Value {
    serde_json::from_str(include_str!("oracle.json")).unwrap()
}
fn rekey_preview(target: &Policy, before: &Scan, after: &Scan, caps: &BTreeMap<String, u64>) -> FenceResult<Vec<u8>> {
    rekey::preview(target, rekey::map(target, before, after, &rekey::moves(before, after), true)?, after, caps)
}
fn policy(bl: &str) -> Policy {
    Policy::load(&Sources::from([(FILES[1].into(), bl.as_bytes().into())])).unwrap()
}
fn file(path: &str, raw: &[u8]) -> FileFacts {
    let (dialect, role) = classify(path).unwrap();
    FileFacts {
        raw_path: path.into(),
        dialect,
        role,
        content_sha256: sha256(raw),
        decode_mode: "utf-8".into(),
        token_count: 0,
        line_count: str::from_utf8(raw).unwrap().lines().count() as u32,
        bodies: vec![],
        imports: vec![],
        directives: vec![],
        errors: vec![],
        ignores: vec![],
        reach: Default::default(),
        names: Default::default(),
        test_integrity: Default::default(),
    }
}
fn import(kind: &str, spec: &str) -> ImportFact {
    ImportFact {
        kind: kind.into(),
        raw_spec: spec.into(),
        line: 1,
        is_type_only: false,
    }
}

fn replay(row: &Value) -> Scan {
    let fs: Vec<Function> = serde_json::from_value(row["functions"].clone()).unwrap();
    let record = &row["record"];
    let path = record["path"].as_str().unwrap();
    let mut f = file(path, &[]);
    f.content_sha256 = record["content_sha256"].as_str().unwrap().into();
    f.line_count = record["line_count"].as_u64().unwrap() as u32;
    for func in &fs {
        let suffix = func.member.strip_prefix(path).unwrap();
        let mut body = record["functions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["symbol"] == suffix)
            .unwrap()
            .clone();
        body["seed_hashes"] = serde_json::json!(func.statements.iter().map(|s| s.key).collect::<Vec<_>>());
        f.bodies.push(serde_json::from_value::<BodyFact>(body).unwrap());
    }
    reduce(vec![f], &Sources::new(), &Config::default(), Some(&fs)).unwrap()
}

fn changed() -> BTreeSet<String> {
    BTreeSet::from(["README".into(), FILES[1].into()])
}
const DAY: &str = "2026-12-14";

#[test]
fn historical_7eefc560_68c03f33_and_content_preserving_twin() {
    let v = vectors();
    let old = replay(&v["old"]);
    let new = replay(&v["new"]);
    assert_eq!(old.families[0].id, "cf-9941c386");
    assert_eq!(new.families[0].id, "cf-6d62d612");
    assert_eq!(new.families[0].tokens, 201);
    let target = policy(v["initial"].as_str().unwrap());
    let preview = v["preview"].as_str().unwrap();
    let proposal = policy(preview);
    // The actual move also changed main(). The canonical transport is unavailable.
    assert!(rekey_preview(&target, &old, &new, &BTreeMap::new()).is_err());
    for before in [&old, &new] {
        let out = compare(&target, &target, before, &new, &new, &changed(), DAY).unwrap();
        assert!(
            out.findings
                .iter()
                .any(|f| f.rule == "goodfence-clone-new" && f.symbol == "cf-6d62d612" && f.line == 229)
        );
    }
    let mut pure = replay(&v["old"]);
    let path = &new.files[0].raw_path;
    pure.files[0].raw_path = path.clone();
    pure.resolution = resolvers::resolve(&pure.files, &Sources::new(), &[]).unwrap();
    pure.families = new.families.clone();
    let bytes = rekey_preview(&target, &old, &pure, &BTreeMap::new()).unwrap();
    assert_eq!(bytes, preview.as_bytes());
    assert!(
        !compare(&target, &target, &old, &pure, &pure, &changed(), DAY)
            .unwrap()
            .ok
    );
    for (a, before) in [(&target, &old), (&proposal, &pure)] {
        assert!(
            compare(a, &proposal, before, &pure, &pure, &changed(), DAY)
                .unwrap()
                .ok
        );
    }
    for text in [
        format!("{preview}\n"),
        preview.replace("tokens = 201", "tokens = 202"),
    ] {
        assert!(
            !compare(&target, &policy(&text), &old, &pure, &pure, &changed(), DAY)
                .unwrap()
                .ok
        );
    }
    let higher = policy(&v["initial"].as_str().unwrap().replace("201", "250"));
    for cap in [200, 220, 251] {
        let result = rekey_preview(
            &higher,
            &old,
            &pure,
            &BTreeMap::from([("cf-6d62d612".into(), cap)]),
        );
        assert_eq!(result.is_ok(), cap == 220);
    }
    pure.families[0].tokens += 1;
    assert!(rekey_preview(&target, &old, &pure, &BTreeMap::new()).is_err());
    pure.families[0].tokens -= 1;
    let mut extra = pure.files[0].clone();
    extra.raw_path = "copy.py".into();
    pure.files.push(extra);
    assert!(rekey_preview(&target, &old, &pure, &BTreeMap::new()).is_err());
    pure.files.pop();
    pure.files[0].role = crate::facts_types::FileRole::Test;
    assert!(rekey_preview(&target, &old, &pure, &BTreeMap::new()).is_err());
    pure.files[0].role = crate::facts_types::FileRole::Production;
    pure.files[0].raw_path = "clu_sense/__init__.py".into();
    assert!(rekey_preview(&target, &old, &pure, &BTreeMap::new()).is_err());
}

#[test]
fn a_change_of_the_policy_alone_names_an_old_copy_unless_an_exception_covered_it() {
    let v = vectors();
    let (scan, cases) = (replay(&v["new"]), &v["transitions"]);
    let (mut named, mut blocked) = (0, 0);
    for case in cases["cases"].as_array().unwrap() {
        // The numbers of the baseline (none, the cap 201, 200 or 230), of the variant and of the waiver (none, or its last day).
        let [a, b] = [0, 1].map(|side| [1, 2, 3].map(|file| case[side][file].as_u64().unwrap()));
        let [target, proposal] = [0, 1].map(|side| {
            let table = |file: usize| cases["tables"][file][case[side][file].as_u64().unwrap() as usize].as_str().unwrap();
            let rows = FILES.iter().enumerate().filter(|(i, _)| *i == 0 || !table(*i).is_empty());
            Policy::load(&rows.map(|(i, path)| ((*path).to_owned(), table(i).as_bytes().to_vec())).collect()).unwrap()
        });
        let day = case[2].as_str().unwrap();
        let too_long = |[cap, variant, _]: [u64; 3]| variant == 0 && cap == 2;
        let runs = |waiver: u64| waiver > 0 && *day <= *format!("2026-12-{}", 12 + waiver);
        let copy = b[..2] == [0, 0] && !runs(b[2]);
        // The target had no exception at all, not even one that has run out.
        let old_copy = a == [0, 0, 0];
        let result = compare(&target, &proposal, &scan, &scan, &scan, &BTreeSet::from([FILES[1].into()]), day).unwrap();
        let found = |rule: &str, severity: &str| result.findings.iter().any(|f| f.rule == rule && f.severity == severity);
        for (rule, there, old) in [("goodfence-clone-new", copy, old_copy), ("goodfence-clone-grown", too_long(b), too_long(a))] {
            assert_eq!([found(rule, "HARD FAIL"), found(rule, "WARN")], [there && !old, there && old], "{rule} {case}");
            named += usize::from(there && old);
            blocked += usize::from(there && !old);
        }
    }
    assert!(named > 9 && blocked > 9, "{named} {blocked}");
}

#[test]
fn python_four_policy_transitions() {
    let v = vectors();
    let scan = replay(&v["new"]);
    // On the target the copies are not there yet, else each of them would be an old one.
    let mut before = replay(&v["new"]);
    before.families.clear();
    let cases = &v["transitions"];
    let load = |state: &Value| {
        let mut data = Sources::new();
        for (i, path) in FILES.iter().enumerate() {
            let value = cases["tables"][i][state[i].as_u64().unwrap() as usize]
                .as_str()
                .unwrap();
            if !value.is_empty() || i == 0 {
                data.insert(path.to_string(), value.as_bytes().to_vec());
            }
        }
        Policy::load(&data).unwrap()
    };
    let mut faults = 0;
    for case in cases["cases"].as_array().unwrap() {
        let a = load(&case[0]);
        let b = load(&case[1]);
        let day = case[2].as_str().unwrap();
        assert_eq!(b.digest, case[5]);
        let result = compare(&a, &b, &before, &scan, &scan, &changed(), day).unwrap();
        let rules: BTreeSet<_> = result
            .findings
            .iter()
            .filter(|f| f.hard())
            .map(|f| f.rule.as_str())
            .collect();
        assert_eq!(
            rules.contains("goodfence-policy-mixed"),
            case[3].as_bool().unwrap(),
            "{case}"
        );
        if case[3] == false {
            assert_eq!(serde_json::json!(rules), case[4], "{case}");
        }
        faults += usize::from(case[0] != case[1]);
    }
    assert_eq!(faults, 100);
}

fn fact_fixture(src: &PaddedSource<'_>) -> FenceResult<FileFacts> {
    assert_eq!(src.padded.len(), src.data.len() + 32);
    assert_eq!(&src.padded[src.data.len()..], &[0; 32]);
    let mut f = file(src.raw_path, src.data);
    match src.raw_path {
        "a.ts" => {
            f.imports.push(import("require", "./dep"));
            f.token_count = 7;
        }
        "a.tsx" => f.token_count = 3,
        "x/__init__.py" => {
            f.imports.push(import("from", ". import mod"));
            f.token_count = 4;
        }
        "x/mod.py" => {
            f.imports.push(import("import", "x"));
            f.token_count = 2;
            f.directives.push(DirectiveFact {
                kind: "suppression".into(),
                rule: "# noqa".into(),
                line: 2,
                end_line: 0,
                detail: "# noqa".into(),
            });
        }
        _ => {}
    }
    Ok(f)
}
#[test]
fn python_jsonl_dialect_layer_init_scc_and_newlines() {
    let v = vectors();
    let mut streams = vec![];
    for eol in ["lf", "crlf"] {
        let case = &v["streams"][eol];
        let mut src = Sources::from([(FILES[0].into(), v["cfg"].as_str().unwrap().as_bytes().to_vec())]);
        for (p, data) in case["files"].as_object().unwrap() {
            src.insert(p.clone(), data.as_str().unwrap().as_bytes().into());
        }
        let cfg = Config::parse(&src).unwrap();
        for workers in [1, 2, 4] {
            let mut files = batch(&src, &cfg, Some(workers), fact_fixture).unwrap();
            files.reverse();
            let r = resolvers::resolve(&files, &src, cfg.rules()).unwrap();
            assert_eq!(r.packages["python:x"].components(), vec![vec!["x", "x.mod"]]);
            assert!(
                r.layers
                    .keys()
                    .any(|k| k.source == "a.ts" && k.target == "dep.ts")
            );
            assert!(!r.layers.keys().any(|k| k.source == "a.tsx"));
            let stream = facts::encode_snapshot(&files, &[], &r, "memory", None).unwrap();
            assert_eq!(stream, case["stream"].as_str().unwrap());
            streams.push(stream);
        }
    }
    assert_ne!(streams[0], streams[3], "raw SHA-256 must cover original bytes");
    let normalized = |s: &str| {
        s.lines()
            .map(|l| {
                let mut v: Value = serde_json::from_str(l).unwrap();
                v.as_object_mut().unwrap().remove("content_sha256");
                v
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(normalized(&streams[0]), normalized(&streams[3]));
}

#[test]
fn weighted_seeds_and_genuine_blake2s_collision() {
    for n in [1, 2, 16, 17] {
        let mut fs = vec![];
        for i in 0..n {
            let statements = [1, 2, 3, 4, 100 + i]
                .map(|key| Statement {
                    key,
                    weight: 50,
                    tokens: [key.to_string()].iter().collect(),
                })
                .to_vec();
            fs.push(Function {
                member: format!("f::{i}"),
                language: "rust".into(),
                weight: 250,
                digest: i.to_string(),
                statements,
            });
        }
        let result = detect_clones(&fs).unwrap();
        if n == 2 || n == 16 {
            assert_eq!(result[0].tokens, 200 * (n - 1));
        } else {
            assert!(result.is_empty());
        }
        for i in 1..fs.len() {
            fs[i].digest = "0".into();
            fs[i].statements = fs[0].statements.clone();
        }
        let exact = detect_clones(&fs).unwrap();
        if n > 1 {
            assert_eq!(exact.len(), 1);
            assert_eq!(exact[0].tokens, 250 * (n - 1));
        }
    }
    let rows = [34536, 100853].map(|i| {
        let members = vec![format!("a::{i}"), format!("b::{i}")];
        Family {
            id: family_id(&members),
            members,
            tokens: 201,
        }
    });
    for row in &rows {
        assert_eq!(row.id, "cf-4e892e48");
        verify_ids([row]).unwrap();
    }
    assert!(verify_ids(&rows).is_err());
}

#[test]
fn deep_tarjan_and_folded_guards() {
    let mut g = Package::default();
    for i in 1..25000 {
        g.link(&(i - 1).to_string(), &i.to_string(), ("x".into(), 1));
    }
    assert!(g.components().is_empty());
    g.link("24999", "0", ("x".into(), 2));
    assert_eq!(g.components()[0].len(), 25000);
    let globs = ["Admin/**".into()];
    assert!(!matches_posix_glob("admin/x", &globs));
    assert!(matches_security_glob("Ａdmin/x", &globs));
    assert!(matches_security_glob("ADMIN/x", &globs));
    assert_eq!(fold_key("Ｃargo.LOCK"), fold_key("Cargo.lock"));
    assert!(authority::date("2026-02-29").is_err());
    assert!(authority::date("2024-02-29").is_ok());
}

#[test]
fn unreal_15000_header_resolution() {
    let mut data = Sources::from([
        (
            "Game.uproject".into(),
            br#"{"Modules":[{"Name":"Game","Type":"Runtime"}]}"#.to_vec(),
        ),
        ("Source/Game.Target.cs".into(), vec![]),
        ("Source/Game/Game.Build.cs".into(), b"\"A\"".to_vec()),
    ]);
    let mut files = vec![];
    for i in 0..15000 {
        let p = format!("Source/Game/H{i}.h");
        let mut f = file(&p, b"");
        if i != 0 {
            f.imports.push(import("include", &format!("H{}.h", i - 1)));
        }
        files.push(f);
        data.insert(p, vec![]);
    }
    let a = resolvers::resolve(&files, &data, &[]).unwrap();
    assert_eq!(a.packages["cpp:Source"].edges.len(), 14999);
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().canonicalize().unwrap();
        let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .canonicalize()
            .unwrap();
        assert!(!root.starts_with(checkout), "TMPDIR must be outside the checkout");
        let path = root.join(format!(
            "goodfence-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn packed_git_threshold() {
    let temp = Fixture::new();
    let root = &temp.0;
    let admin = root.join(".git");
    let files: BTreeMap<String, String> = serde_json::from_str(include_str!("packed.json")).unwrap();
    for (path, hex) in files {
        let dest = admin.join(path);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        fs::write(dest, bytes).unwrap();
    }
    let lf = "# a line of text\n".repeat(100) + "x=2\n";
    let crlf = lf.replace('\n', "\r\n");
    let path = root.join("probe.py");
    fs::write(&path, &crlf).unwrap();
    let disk = objects::inputs(root, "HEAD", false).unwrap();
    assert_eq!(disk.base.data["probe.py"], lf.as_bytes());
    assert_eq!(disk.candidate.data["probe.py"], crlf.as_bytes());
    {
        use resolvers::ctx::Read;
        let mut source = SnapshotSource::new(Some(root), false, &disk);
        let paths = ["probe.py", "absent", "probe.py"];
        let expected = |text: &str| [Some(text.as_bytes().to_vec()), None, Some(text.as_bytes().to_vec())];
        assert_eq!(std::sync::Mutex::new(Side::Base(&mut source)).read(&paths).unwrap(), expected(&lf));
        assert_eq!(std::sync::Mutex::new(Side::Candidate(&mut source)).read(&paths).unwrap(), expected(&crlf));
    }
    fs::create_dir(root.join("scale")).unwrap();
    for i in 0..5000 {
        fs::write(root.join(format!("scale/{i}")), []).unwrap();
    }
    fs::write(&path, &lf).unwrap();
    let packed = objects::inputs(root, "HEAD", false).unwrap();
    assert_eq!(packed.candidate.records.len(), 5001);
    assert_eq!(packed.candidate.data, packed.base.data);
    fs::write(&path, &crlf).unwrap();
    let raw = objects::inputs(root, "HEAD", false).unwrap();
    assert_eq!(raw.candidate.data, disk.candidate.data);
    let p = policy("schema=1\ndetector=\"goodfence/2\"\n");
    // Same path universe and date. The only raw change is the worktree EOL.
    let projected = |s: &Sources| {
        let fs = batch(s, &p.config, None, fact_fixture).unwrap();
        let scan = reduce(fs, s, &p.config, None).unwrap();
        let gate = compare(&p, &p, &scan, &scan, &scan, &BTreeSet::new(), DAY).unwrap();
        assert!(gate.ok);
        let facts = facts::encode_snapshot(&scan.files, &[], &scan.resolution, "team", Some(&gate)).unwrap();
        let mut rows = facts
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect::<Vec<_>>();
        rows[1].as_object_mut().unwrap().remove("content_sha256");
        (rows, serde_json::to_value(gate).unwrap())
    };
    assert_eq!(projected(&raw.candidate.data), projected(&packed.candidate.data));
    let tree = objects::inputs(root, "HEAD", true).unwrap();
    assert_eq!(tree.candidate.data, packed.candidate.data);
}

#[test]
fn canonical_package_move_and_init_cycle_denial() {
    let v = vectors();
    let load = |i: usize| {
        Policy::load(&Sources::from([
            (FILES[0].into(), v["cfg"].as_str().unwrap().as_bytes().to_vec()),
            (
                FILES[1].into(),
                v["packages"][i].as_str().unwrap().as_bytes().to_vec(),
            ),
        ]))
        .unwrap()
    };
    let (a, b) = (load(0), load(1));
    let package = |name: &str, cycle: bool| {
        let mut init = file(&format!("{name}/__init__.py"), b"");
        if cycle {
            init.imports.push(import("from", ". import mod"));
        }
        let mut module = file(&format!("{name}/mod.py"), b"from . import *\n# noqa\n");
        module.imports.push(import("from", ". import *"));
        module.directives.push(DirectiveFact {
            kind: "suppression".into(),
            rule: "# noqa".into(),
            line: 2,
            end_line: 0,
            detail: "# noqa".into(),
        });
        reduce(vec![init, module], &Sources::new(), &a.config, None).unwrap()
    };
    let before = package("x", false);
    let after = package("y", false);
    let bytes = rekey_preview(&a, &before, &after, &BTreeMap::new()).unwrap();
    assert_eq!(bytes, v["packages"][1].as_str().unwrap().as_bytes());
    let verdict = compare(&a, &b, &before, &after, &after, &changed(), DAY).unwrap();
    assert!(verdict.ok, "{verdict:?}");
    let cycle = package("y", true);
    assert!(rekey_preview(&a, &before, &cycle, &BTreeMap::new()).is_err());
    assert!(
        !compare(&a, &b, &before, &cycle, &cycle, &changed(), DAY)
            .unwrap()
            .ok
    );
    assert!(
        !compare(&b, &b, &after, &cycle, &cycle, &BTreeSet::new(), DAY)
            .unwrap()
            .ok
    );
}

#[test]
fn cargo_manifest_and_module_layer_sites() {
    let cfg = br#"[[layers.forbid]]
id="demo"
langs=["rust"]
from=["**"]
to=["**"]
reason="forbidden"
[[layers.forbid]]
id="other"
langs=["rust"]
from=["**"]
to_external=["foo","bar"]
reason="other"
"#;
    let src=Sources::from([
        (FILES[0].into(),cfg.to_vec()),
        ("Cargo.toml".into(),b"[package]\nname=\"sample\"\n[dependencies]\nlocal={path=\"local\"}\nfoo=\"*\"\n[dev-dependencies]\nbar=\"2\"\n".to_vec()),
        ("local/Cargo.toml".into(),b"[package]\nname=\"local\"\n".to_vec()),
        ("src/lib.rs".into(),b"mod task;\nuse local::abc;\nuse foo::Thing;\n".to_vec()),
        ("src/task.rs".into(),b"use crate::xyz;\n".to_vec()),
        ("local/src/lib.rs".into(),vec![]),
    ]);
    let files = batch(&src, &Config::parse(&src).unwrap(), None, |s| {
        let mut f = file(s.raw_path, s.data);
        match s.raw_path {
            "src/lib.rs" => {
                f.imports = vec![
                    import("mod", "task"),
                    import("use", "local::abc"),
                    import("use", "foo::Thing"),
                ]
            }
            "src/task.rs" => f.imports.push(import("use", "crate::xyz")),
            _ => {}
        }
        Ok(f)
    })
    .unwrap();
    let rules = Config::parse(&src).unwrap();
    let r = resolvers::resolve(&files, &src, rules.rules()).unwrap();
    let actual: Vec<_> = r.layers.iter().map(|(k, s)| (&k.source, &k.target, s)).collect();
    assert_eq!(
        serde_json::json!(actual),
        serde_json::json!([
            [
                "Cargo.toml",
                "local/Cargo.toml",
                [[4, 39, "cargo-dep", "[\"dependencies\",\"local\"]"]]
            ],
            ["src/lib.rs", "src/task.rs", [[1, 0, "rust-mod", ""]]],
            ["src/task.rs", "src/lib.rs", [[1, 0, "rust-use", ""]]],
            [
                "Cargo.toml",
                "bar",
                [[7, 87, "cargo-dep", "[\"dev-dependencies\",\"bar\"]"]]
            ],
            [
                "Cargo.toml",
                "foo",
                [[5, 60, "cargo-dep", "[\"dependencies\",\"foo\"]"]]
            ],
        ])
    );
}

#[test]
fn shader_package_resolution() {
    let cfg = br#"languages=["wgsl"]
[layers.wgsl]
package_root="shaders"
[[layers.forbid]]
id="demo"
langs=["wgsl"]
from=["**"]
to=["**"]
reason="forbidden"
"#;
    let src = Sources::from([
        (FILES[0].into(), cfg.to_vec()),
        (
            "shaders/sub/a.wesl".into(),
            b"import package::lib::foo;\n".to_vec(),
        ),
        ("shaders/lib.wesl".into(), b"fn foo() {}\n".to_vec()),
    ]);
    let config = Config::parse(&src).unwrap();
    let files = batch(&src, &config, None, |s| {
        let mut f = file(s.raw_path, s.data);
        if s.raw_path.ends_with("/a.wesl") {
            f.imports.push(import("wesl-import", "package::lib::foo"));
        }
        Ok(f)
    })
    .unwrap();
    let scan = reduce(files, &src, &config, None).unwrap();
    let (key, sites) = scan.resolution.layers.first_key_value().unwrap();
    assert_eq!(key.target, "shaders/lib.wesl");
    assert_eq!(sites.first().unwrap().1, 21);
    assert_eq!(scan.resolution.packages["wgsl:workspace"].edges.len(), 1);
}

#[test]
fn closure_uses_one_date_and_waiver_expiry_is_inclusive() {
    let v = vectors();
    let scan = replay(&v["new"]);
    let tables = &v["transitions"]["tables"];
    let data = Sources::from([
        (
            FILES[1].into(),
            tables[1][0].as_str().unwrap().as_bytes().to_vec(),
        ),
        (
            FILES[3].into(),
            tables[3][2].as_str().unwrap().as_bytes().to_vec(),
        ),
    ]);
    let p = Policy::load(&data).unwrap();
    let empty = BTreeSet::new();
    for day in ["2026-12-13", DAY, "2026-12-15"] {
        for diff in [&empty, &changed()] {
            let out = compare(&p, &p, &scan, &scan, &scan, diff, day).unwrap();
            if day <= DAY {
                assert!(out.ok, "{out:?}");
                assert_eq!(out.waived.len(), 1);
            } else {
                assert!(!out.ok);
                assert!(out.findings.iter().any(|f| f.rule == "goodfence-waiver-expired"));
                assert!(out.findings.iter().any(|f| f.rule == "goodfence-clone-new"));
            }
        }
    }
}

#[test]
fn cargo_workspace_member_sites_match_python() {
    let case: Value = serde_json::from_str(include_str!("cargo_oracle.json")).unwrap();
    let mut data = Sources::from([(
        FILES[0].into(),
        case["config"].as_str().unwrap().as_bytes().into(),
    )]);
    for (path, text) in case["files"].as_object().unwrap() {
        data.insert(path.clone(), text.as_str().unwrap().as_bytes().into());
    }
    let cfg = Config::parse(&data).unwrap();
    let resolve = |data: &Sources| {
        let files = batch(data, &cfg, None, fact_fixture).unwrap();
        resolvers::resolve(&files, data, cfg.rules())
    };
    let r = resolve(&data).unwrap();
    let edges: Vec<_> = r
        .layers
        .iter()
        .map(|(k, s)| (&k.source, &k.kind, &k.target, s))
        .collect();
    assert_eq!(serde_json::json!(edges), case["edges"]);

    let root = data.get_mut("ws/Cargo.toml").unwrap();
    let pos = "[workspace]\n".len();
    root.splice(pos..pos, b"exclude=['crates/app']\n".iter().copied());
    let errors = resolve(&data).unwrap().layer_errors;
    let errors: Vec<_> = errors.iter().map(|e| (e.path.as_str(), e.cause.as_str())).collect();
    // The second one is a member only as a dependency of the first.
    let alone = ["ws/crates/app/Cargo.toml", "ws/implicit/Cargo.toml"];
    assert_eq!(errors, alone.map(|path| (path, "cargo-workspace-dependency")));
}

#[test]
fn jsts_loader_syntax_is_scoped_to_matching_layer_rules() {
    let broken = b"export function f() { return import('.\n".to_vec();
    let baseline = b"schema = 1\ndetector = \"goodfence/2\"\n[suppressions]\n".to_vec();
    let base_src = Sources::from([
        ("web/a.ts".into(), broken.clone()),
        ("web/a.test.ts".into(), broken.clone()),
        ("other/b.ts".into(), broken),
    ]);
    let cfg_plain = Config::parse(&base_src).unwrap();
    let files_plain = batch(&base_src, &cfg_plain, None, crate::cfamily::extract_cfamily).unwrap();
    let scan_plain = reduce(files_plain, &base_src, &cfg_plain, None).unwrap();
    let jsonl_plain = facts::encode_snapshot(&scan_plain.files, &[], &scan_plain.resolution, &cfg_plain.mode, None).unwrap();
    for line in jsonl_plain.lines().skip(1) {
        let rec: Value = serde_json::from_str(line).unwrap();
        assert_eq!(rec["errors"], serde_json::json!([]), "{line}");
    }
    let pol_plain = Policy::load(&Sources::from([(FILES[1].into(), baseline.clone())])).unwrap();
    let out_plain = compare(&pol_plain, &pol_plain, &scan_plain, &scan_plain, &scan_plain, &BTreeSet::new(), DAY).unwrap();
    assert!(out_plain.ok && out_plain.findings.is_empty(), "{out_plain:?}");

    let mut layered_src = base_src.clone();
    let layered_cfg = br#"schema = 1
mode = "team"
target = "main"
[[layers.forbid]]
id = "r1"
langs = ["jsts"]
from = ["web/**"]
to = ["other/**"]
reason = "no"
"#
    .to_vec();
    layered_src.insert(FILES[0].into(), layered_cfg.clone());
    let cfg_layered = Config::parse(&layered_src).unwrap();
    let files_layered = batch(&layered_src, &cfg_layered, None, crate::cfamily::extract_cfamily).unwrap();
    let scan_layered = reduce(files_layered, &layered_src, &cfg_layered, None).unwrap();
    let jsonl_layered = facts::encode_snapshot(&scan_layered.files, &[], &scan_layered.resolution, &cfg_layered.mode, None).unwrap();
    let by_path: BTreeMap<String, Value> = jsonl_layered
        .lines()
        .skip(1)
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            (v["path"].as_str().unwrap().to_string(), v)
        })
        .collect();
    assert_eq!(by_path["other/b.ts"]["errors"], serde_json::json!([]));
    for guarded in ["web/a.ts", "web/a.test.ts"] {
        assert_eq!(
            by_path[guarded]["errors"],
            serde_json::json!([{"cause": "jsts-loader-syntax", "detail": "", "line": 1, "rule": "r1"}]),
            "{guarded}"
        );
    }

    // `check` authority must also scope `jsts-loader-syntax` via `r.layer_errors` (0 findings on other/b.ts, rule "r1" on web/*)
    let pol_layered = Policy::load(&Sources::from([
        (FILES[0].into(), layered_cfg),
        (FILES[1].into(), baseline),
    ]))
    .unwrap();
    let out_layered = compare(
        &pol_layered,
        &pol_layered,
        &Scan::empty(),
        &scan_layered,
        &scan_layered,
        &BTreeSet::new(),
        DAY,
    )
    .unwrap();
    assert!(!out_layered.ok);
    let layer_findings: Vec<_> = out_layered
        .findings
        .iter()
        .map(|f| (f.rule.as_str(), f.file.as_str(), f.symbol.as_str(), f.detail.as_str()))
        .collect();
    assert_eq!(
        layer_findings,
        vec![
            (
                "goodfence-layer-input-integrity",
                "web/a.test.ts",
                r#"["r1","jsts","web/a.test.ts","jsts-loader-syntax"]"#,
                "jsts-loader-syntax. no",
            ),
            (
                "goodfence-layer-input-integrity",
                "web/a.ts",
                r#"["r1","jsts","web/a.ts","jsts-loader-syntax"]"#,
                "jsts-loader-syntax. no",
            ),
        ]
    );
}

#[test]
fn skip_added_and_bare_cr_waivers_are_rejected_in_authority() {
    assert!(authority::non_waivable("goodfence-test-skip-added"));
    assert!(authority::non_waivable("goodfence-bare-cr"));

    let baseline = b"schema = 1\ndetector = \"goodfence/2\"\n[suppressions]\n".to_vec();
    let waivers = br#"schema = 1
[[waiver]]
id = "w-skip"
rule = "goodfence-test-skip-added"
symbol = "*"
reason = "bypass"
expires = "2099-12-31"
[[waiver]]
id = "w-cr"
rule = "goodfence-bare-cr"
symbol = "*"
reason = "bypass"
expires = "2099-12-31"
"#
    .to_vec();
    let pol = Policy::load(&Sources::from([
        (FILES[1].into(), baseline),
        (FILES[3].into(), waivers),
    ]))
    .unwrap();
    let empty_src = Sources::new();
    let before = reduce(vec![], &empty_src, &pol.config, None).unwrap();
    let after_src = Sources::from([(
        "tests/test_smuggle.py".into(),
        b"x=1\r# '''\nimport pytest\n@pytest.mark.skip\ndef test_s(): assert 0\n# '''\n".to_vec(),
    )]);
    let after_files = batch(&after_src, &pol.config, None, crate::python::extract_python_v2).unwrap();
    let after = reduce(after_files, &after_src, &pol.config, None).unwrap();
    let changed = BTreeSet::from(["tests/test_smuggle.py".into()]);
    let out = compare(&pol, &pol, &before, &after, &after, &changed, DAY).unwrap();
    assert!(!out.ok && out.waived.is_empty(), "{out:?}");
    let rules: BTreeSet<_> = out.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains("goodfence-baseline-invalid"), "{out:?}");
    assert!(rules.contains("goodfence-test-skip-added"), "{out:?}");
    assert!(rules.contains("goodfence-bare-cr"), "{out:?}");
}

#[test]
fn widening_layer_selectors_tightens_and_narrowing_requires_review() {
    let load = |more: &str| {
        let cfg = format!(r#"schema = 1
mode = "team"
target = "main"
[[layers.forbid]]
id = "r1"
langs = ["jsts"]
from = ["web/**"{more}]
to = ["other/**"{more}]
reason = "no"
"#);
        Policy::load(&Sources::from([
            (FILES[0].into(), cfg.into_bytes()),
            (FILES[1].into(), b"schema=1\ndetector='goodfence/2'\n[suppressions]\n".to_vec()),
        ])).unwrap()
    };
    let small = load("");
    let large = load(", 'extra/**'");
    let scan = reduce(vec![], &Sources::new(), &small.config, None).unwrap();
    let changed = BTreeSet::from([FILES[0].to_string(), "web/file.js".to_string()]);
    let check = |a, b| compare(a, b, &scan, &scan, &scan, &changed, DAY).unwrap();
    let widened = check(&small, &large);
    assert!(widened.ok, "{widened:?}");
    for key in ["from", "to"] {
        assert!(widened.notices.iter().any(|n| n.contains(&format!(".{key} widened"))));
    }
    let narrowed = check(&large, &small);
    assert!(!narrowed.ok);
    assert!(narrowed.findings.iter().any(|f| f.rule == "goodfence-policy-mixed"));
}

#[test]
fn symmetric_skip_ratchet_closes_n1_n2_n2b_n3_without_false_positives() {
    let cases = [
        ("n1_koi8r", "tests/test_payments.py",
            "# -*- coding: koi8-r -*-\nimport pytest\n\n\ndef test_pay():\n    assert 1 + 1 == 2\n",
            "# -*- coding: koi8-r -*-\nimport pytest\n\n\n@pytest.mark.skip\ndef test_pay():\n    assert 1 + 1 == 3\n",
            false, Some((5, "Python unsupported coding cookie"))),
        ("n1_cp1251_del", "tests/test_payments.py",
            "# -*- coding: cp1251 -*-\nimport pytest\nx = 1\ndef test_pay():\n    assert True\n",
            "# -*- coding: cp1251 -*-\nimport pytest\ndef test_pay():\n    assert True\n",
            false, Some((1, "Python unsupported coding cookie"))),
        ("n2_unwrap", "tests/test_payments.py",
            "import pytest\nNOTES = \"\"\"\n@pytest.mark.skip\n\"\"\"\ndef test_pay():\n    assert 1 + 1 == 3\n",
            "import pytest\n@pytest.mark.skip\ndef test_pay():\n    assert 1 + 1 == 3\n",
            false, Some((2, "Python pytest/unittest skip"))),
        ("n2b_reproducer_rm", "tests/test_payments.py",
            "import pytest\n@pytest.mark.skip(\n    reason=\"reproducer: issue-1\",\n)\ndef test_pay():\n    assert 0\n",
            "import pytest\n@pytest.mark.skip(\n)\ndef test_pay():\n    assert 0\n",
            false, Some((2, "Python pytest/unittest skip"))),
        ("n3_move_skip", "tests/test_payments.py",
            "import pytest\n\n\n@pytest.mark.skip\ndef test_ui():\n    assert ui_ok()\n\n\ndef test_pay():\n    assert 1 == 1\n",
            "import pytest\n\n\ndef test_ui():\n    assert ui_ok()\n\n\n@pytest.mark.skip\ndef test_pay():\n    assert 1 == 2\n",
            false, Some((8, "Python pytest/unittest skip"))),
        ("n3_rust_move_ignore", "crates/a/tests/pay.rs",
            "#[test]\n#[ignore]\nfn ui() { assert!(ui_ok()); }\n\n#[test]\nfn pay() { assert_eq!(1, 1); }\n",
            "#[test]\nfn ui() { assert!(ui_ok()); }\n\n#[test]\n#[ignore]\nfn pay() { assert_eq!(1, 2); }\n",
            false, Some((5, "Rust #[ignore]"))),
        ("neg_untouched_skip", "tests/test_payments.py",
            "import pytest\n\n\n\n@pytest.mark.skip\ndef test_old():\n    assert False\n\n\n\ndef test_other():\n    assert 1 == 1\n",
            "import pytest\n\n\n\n@pytest.mark.skip\ndef test_old():\n    assert False\n\n\n\ndef test_other():\n    assert 2 == 2\n",
            true, None),
        ("neg_shifted_untouched_skip", "tests/test_payments.py",
            "import pytest\n@pytest.mark.skip\ndef test_old():\n    assert False\n",
            "# header\nimport pytest\n@pytest.mark.skip\ndef test_old():\n    assert False\n",
            true, None),
    ];

    let cfg = b"schema = 1\nmode = \"team\"\ntarget = \"main\"\n".to_vec();
    let baseline = b"schema = 1\ndetector = \"goodfence/2\"\n[suppressions]\n".to_vec();
    let pol = Policy::load(&Sources::from([
        (FILES[0].into(), cfg.clone()),
        (FILES[1].into(), baseline.clone()),
    ]))
    .unwrap();

    for (name, path, base_src, cand_src, expect_ok, expect_hit) in cases {
        let base_map = Sources::from([
            (FILES[0].into(), cfg.clone()),
            (path.into(), base_src.as_bytes().to_vec()),
        ]);
        let cand_map = Sources::from([
            (FILES[0].into(), cfg.clone()),
            (path.into(), cand_src.as_bytes().to_vec()),
        ]);
        let config = Config::parse(&cand_map).unwrap();
        let base_files = batch(&base_map, &config, None, extract).unwrap();
        let cand_files = batch(&cand_map, &config, None, extract).unwrap();
        let base_scan = reduce(base_files, &base_map, &config, None).unwrap();
        let cand_scan = reduce(cand_files, &cand_map, &config, None).unwrap();
        let changed = BTreeSet::from([path.to_string()]);
        let added = BTreeMap::from([(
            path.to_string(),
            crate::authority::added_line_numbers(base_src.as_bytes(), cand_src.as_bytes()),
        )]);
        let diff = DiffLines {
            changed: &changed,
            added: &added,
        };
        let out = compare_with_added(&pol, &pol, &base_scan, &cand_scan, &cand_scan, diff, DAY).unwrap();
        assert_eq!(out.ok, expect_ok, "{}: {out:?}", name);
        if let Some((line, sym)) = expect_hit {
            assert_eq!(
                out.findings
                    .iter()
                    .map(|f| (f.rule.as_str(), f.line, f.symbol.as_str()))
                    .collect::<Vec<_>>(),
                vec![("goodfence-test-skip-added", line, sym)],
                "{}",
                name
            );
        } else {
            assert!(out.findings.is_empty(), "{}: {out:?}", name);
        }
    }
}

#[test]
fn n4_webpack_inline_loader_edges_match_python_across_roles() {
    let cfg = br#"schema = 1
mode = "team"
target = "main"
[[layers.forbid]]
id = "r1"
langs = ["jsts"]
from = ["web/**"]
to = ["other/**"]
reason = "no"
"#
    .to_vec();
    let baseline = b"schema = 1\ndetector = \"goodfence/2\"\n[suppressions]\n".to_vec();
    let src = Sources::from([
        (FILES[0].into(), cfg.clone()),
        ("other/b.ts".into(), b"export const b = 1;\n".to_vec()),
        ("other/unguarded.js".into(), b"import x from 'val-loader!../other/b';\n".to_vec()),
        ("web/a.js".into(), b"import x from 'val-loader!../other/b';\n".to_vec()),
        ("web/a.test.js".into(), b"import x from 'val-loader!../other/b';\n".to_vec()),
        ("web/d.ts".into(), b"export const f = () => import('raw-loader!../other/y');\n".to_vec()),
        ("web/s.js".into(), b"const z = require('style-loader!../other/z.css');\n".to_vec()),
        ("web/e.spec.ts".into(), b"import x from '!!val-loader!../other/b';\n".to_vec()),
        ("web/m.mjs".into(), b"export * from '-!raw-loader!../other/y';\n".to_vec()),
        ("web/c.cjs".into(), b"module.require('babel-loader/lib!../other/z');\n".to_vec()),
        ("web/j.jsx".into(), b"import x from '!loader!../other/b';\n".to_vec()),
        ("web/t.tsx".into(), b"import('raw-loader!../other/y');\n".to_vec()),
        ("web/clean.ts".into(), b"import r from 'react'; import fs from 'node:fs/promises';\n".to_vec()),
        ("web/plain.ts".into(), b"import x from '../other/b';\n".to_vec()),
    ]);
    let config = Config::parse(&src).unwrap();
    let files = batch(&src, &config, None, crate::cfamily::extract_cfamily).unwrap();
    let scan = reduce(files, &src, &config, None).unwrap();
    let pol = Policy::load(&Sources::from([(FILES[0].into(), cfg), (FILES[1].into(), baseline)])).unwrap();
    let out = compare(&pol, &pol, &Scan::empty(), &scan, &scan, &BTreeSet::new(), DAY).unwrap();
    assert!(!out.ok);
    let actual: Vec<_> = out
        .findings
        .iter()
        .map(|f| (f.rule.as_str(), f.file.as_str(), f.symbol.as_str()))
        .collect();
    assert_eq!(
        actual,
        vec![
            ("goodfence-layer-forbidden", "web/plain.ts", r#"["r1","jsts","web/plain.ts","path","other/b.ts"]"#),
            ("goodfence-layer-unresolved", "web/a.js", r#"["r1","jsts","web/a.js","unresolved","[\"js-import\",\"val-loader!../other/b\"]"]"#),
            ("goodfence-layer-unresolved", "web/a.test.js", r#"["r1","jsts","web/a.test.js","unresolved","[\"js-import\",\"val-loader!../other/b\"]"]"#),
            ("goodfence-layer-unresolved", "web/c.cjs", r#"["r1","jsts","web/c.cjs","unresolved","[\"js-load\",\"[\\\"module.require\\\",\\\"babel-loader/lib!../other/z\\\"]\"]"]"#),
            ("goodfence-layer-unresolved", "web/d.ts", r#"["r1","jsts","web/d.ts","unresolved","[\"js-load\",\"[\\\"import\\\",\\\"raw-loader!../other/y\\\"]\"]"]"#),
            ("goodfence-layer-unresolved", "web/e.spec.ts", r#"["r1","jsts","web/e.spec.ts","unresolved","[\"js-import\",\"!!val-loader!../other/b\"]"]"#),
            ("goodfence-layer-unresolved", "web/j.jsx", r#"["r1","jsts","web/j.jsx","unresolved","[\"js-import\",\"!loader!../other/b\"]"]"#),
            ("goodfence-layer-unresolved", "web/m.mjs", r#"["r1","jsts","web/m.mjs","unresolved","[\"js-export\",\"-!raw-loader!../other/y\"]"]"#),
            ("goodfence-layer-unresolved", "web/s.js", r#"["r1","jsts","web/s.js","unresolved","[\"js-load\",\"[\\\"require\\\",\\\"style-loader!../other/z.css\\\"]\"]"]"#),
            ("goodfence-layer-unresolved", "web/t.tsx", r#"["r1","jsts","web/t.tsx","unresolved","[\"js-load\",\"[\\\"import\\\",\\\"raw-loader!../other/y\\\"]\"]"]"#),
        ]
    );
}

#[path = "history.rs"]
mod history;
#[path = "lockfiles.rs"]
mod lockfiles;
#[path = "extra.rs"]
mod extra;
#[path = "sides.rs"]
mod sides;

/// A chain of loaded tests is followed by these names, so a file that is found under none of them is read again and again.
#[test]
fn an_import_has_the_name_of_its_file() {
    for spec in ["\"sub/h2.h\"", "\"..\\sub\\h2.h\"", "<sub\\h2.h>", "sub/h2.h"] {
        assert_eq!(last_names(spec)[0], "h2", "{spec}");
    }
    assert_eq!(last_names("a.b"), ["a", "b"]);
}
