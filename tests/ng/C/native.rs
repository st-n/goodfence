use super::*;
use crate::{
    authority::{DiffLines, FILES, compare, compare_with_added, rekey_preview},
    custody::paths::matches_posix_glob,
    facts_types::{BodyFact, DirectiveFact, ImportFact},
    graph::{
        Package,
        clones::{Family, Statement, verify_ids},
        family_id,
    },
};
use serde_json::Value;
use std::{collections::BTreeSet, fs};

fn vectors() -> Value {
    serde_json::from_str(include_str!("oracle.json")).unwrap()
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
fn python_four_policy_transitions() {
    let v = vectors();
    let scan = replay(&v["new"]);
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
        let result = compare(&a, &b, &scan, &scan, &scan, &changed(), day).unwrap();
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
            let stream = encode(&files, &r, "memory", None).unwrap();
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
                    tokens: vec![key.to_string()],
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
    assert!(authority::guarded("Ａdmin/x", &globs, &[], &[]));
    assert!(authority::guarded("ADMIN/x", &[], &globs, &[]));
    assert!(authority::guarded(
        "Ｃargo.LOCK",
        &[],
        &[],
        &["Cargo.lock".into()]
    ));
    assert!(authority::date("2026-02-29").is_err());
    assert!(authority::date("2024-02-29").is_ok());
}

#[test]
fn unreal_15000_header_resolution_and_marker_digest() {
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
    *data.get_mut("Source/Game/Game.Build.cs").unwrap() = b"\"B\"".to_vec();
    assert_eq!(a.markers, resolvers::unreal_inventory(&data).unwrap());
    data.remove("Source/Game/Game.Build.cs");
    assert!(resolvers::unreal_inventory(&data).is_err());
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
fn packed_git_threshold_and_receipt_binding() {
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
    let p = policy("schema=1\ndetector=\"goodfence/2\"\n");
    let sign = |input: &objects::Inputs, day| receipt(input, day, false, [&p, &p]);
    assert_eq!(
        sign(&disk, DAY),
        sign(&objects::inputs(root, "HEAD", false).unwrap(), DAY)
    );
    assert_ne!(sign(&disk, DAY), sign(&disk, "2026-12-15"));
    fs::create_dir(root.join("scale")).unwrap();
    for i in 0..5000 {
        fs::write(root.join(format!("scale/{i}")), []).unwrap();
    }
    fs::write(&path, &lf).unwrap();
    let packed = objects::inputs(root, "HEAD", false).unwrap();
    assert_eq!(packed.candidate.records.len(), 5001);
    assert_eq!(packed.candidate.data, packed.base.data);
    assert_ne!(sign(&disk, DAY), sign(&packed, DAY));
    fs::write(&path, &crlf).unwrap();
    let raw = objects::inputs(root, "HEAD", false).unwrap();
    assert_eq!(raw.candidate.data, disk.candidate.data);
    assert_ne!(sign(&raw, DAY), sign(&packed, DAY));
    // Same path universe and date. The only raw change is the worktree EOL.
    let projected = |s: &Sources| {
        let fs = batch(s, &p.config, None, fact_fixture).unwrap();
        let scan = reduce(fs, s, &p.config, None).unwrap();
        let gate = compare(&p, &p, &scan, &scan, &scan, &BTreeSet::new(), DAY).unwrap();
        assert!(gate.ok);
        let facts = encode(&scan.files, &scan.resolution, "team", Some(&gate)).unwrap();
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
        !compare(&b, &b, &cycle, &cycle, &cycle, &BTreeSet::new(), DAY)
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
    assert_eq!(
        resolve(&data).err().unwrap().message,
        "cargo-workspace-dependency"
    );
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
    let jsonl_plain = encode(&scan_plain.files, &scan_plain.resolution, &cfg_plain.mode, None).unwrap();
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
    let jsonl_layered = encode(&scan_layered.files, &scan_layered.resolution, &cfg_layered.mode, None).unwrap();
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
        &scan_layered,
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
fn added_line_numbers_matches_git_semantics_and_fails_closed_on_huge_edits() {
    use crate::authority::added_line_numbers;

    // Identical and deletion-only diffs produce no added lines
    let base_n2 = b"import pytest\nNOTES = \"\"\"\n@pytest.mark.skip\n\"\"\"\ndef test_pay():\n    assert 0\n";
    let cand_n2 = b"import pytest\n@pytest.mark.skip\ndef test_pay():\n    assert 0\n";
    assert!(added_line_numbers(base_n2, base_n2).is_empty());
    assert!(added_line_numbers(base_n2, cand_n2).is_empty());

    // Moving @pytest.mark.skip marks the moved line as added
    let base_n3 = b"import pytest\n\n\n@pytest.mark.skip\ndef test_ui():\n    assert True\n\n\ndef test_pay():\n    assert 1 == 1\n";
    let cand_n3 = b"import pytest\n\n\ndef test_ui():\n    assert True\n\n\n@pytest.mark.skip\ndef test_pay():\n    assert 1 == 2\n";
    assert_eq!(added_line_numbers(base_n3, cand_n3), BTreeSet::from([8, 10]));

    // Inserting header lines above an untouched skip only marks the header lines
    let shifted = added_line_numbers(
        b"import pytest\n@pytest.mark.skip\ndef test_a(): pass\n",
        b"# hdr1\n# hdr2\nimport pytest\n@pytest.mark.skip\ndef test_a(): pass\n",
    );
    assert_eq!(shifted, BTreeSet::from([1, 2]));

    // Edit distance > MAX_D fails closed on the unmatched middle window while keeping untouched prefix/suffix
    let mut big_old = String::from("keep_top\n");
    let mut big_new = String::from("keep_top\n");
    for i in 0..2500 {
        big_old.push_str(&format!("old_{i}\n"));
        big_new.push_str(&format!("new_{i}\n"));
    }
    big_old.push_str("keep_bot\n");
    big_new.push_str("keep_bot\n");
    let big_added = added_line_numbers(big_old.as_bytes(), big_new.as_bytes());
    assert!(!big_added.contains(&1) && !big_added.contains(&2502));
    assert_eq!(big_added.len(), 2500);
}

#[test]
fn symmetric_skip_ratchet_closes_n1_n2_n2b_n3_without_false_positives() {
    struct SkipCase {
        name: &'static str,
        path: &'static str,
        base_src: &'static str,
        cand_src: &'static str,
        expect_ok: bool,
        expect_hit: Option<(u32, &'static str)>,
    }

    let cases = [
        SkipCase {
            name: "n1_koi8r",
            path: "tests/test_payments.py",
            base_src: "# -*- coding: koi8-r -*-\nimport pytest\n\n\ndef test_pay():\n    assert 1 + 1 == 2\n",
            cand_src: "# -*- coding: koi8-r -*-\nimport pytest\n\n\n@pytest.mark.skip\ndef test_pay():\n    assert 1 + 1 == 3\n",
            expect_ok: false,
            expect_hit: Some((5, "Python unsupported coding cookie")),
        },
        SkipCase {
            name: "n1_cp1251_del",
            path: "tests/test_payments.py",
            base_src: "# -*- coding: cp1251 -*-\nimport pytest\nx = 1\ndef test_pay():\n    assert True\n",
            cand_src: "# -*- coding: cp1251 -*-\nimport pytest\ndef test_pay():\n    assert True\n",
            expect_ok: false,
            expect_hit: Some((1, "Python unsupported coding cookie")),
        },
        SkipCase {
            name: "n2_unwrap",
            path: "tests/test_payments.py",
            base_src: "import pytest\nNOTES = \"\"\"\n@pytest.mark.skip\n\"\"\"\ndef test_pay():\n    assert 1 + 1 == 3\n",
            cand_src: "import pytest\n@pytest.mark.skip\ndef test_pay():\n    assert 1 + 1 == 3\n",
            expect_ok: false,
            expect_hit: Some((2, "Python pytest/unittest skip")),
        },
        SkipCase {
            name: "n2b_reproducer_rm",
            path: "tests/test_payments.py",
            base_src: "import pytest\n@pytest.mark.skip(\n    reason=\"reproducer: issue-1\",\n)\ndef test_pay():\n    assert 0\n",
            cand_src: "import pytest\n@pytest.mark.skip(\n)\ndef test_pay():\n    assert 0\n",
            expect_ok: false,
            expect_hit: Some((2, "Python pytest/unittest skip")),
        },
        SkipCase {
            name: "n3_move_skip",
            path: "tests/test_payments.py",
            base_src: "import pytest\n\n\n@pytest.mark.skip\ndef test_ui():\n    assert True\n\n\ndef test_pay():\n    assert 1 == 1\n",
            cand_src: "import pytest\n\n\ndef test_ui():\n    assert True\n\n\n@pytest.mark.skip\ndef test_pay():\n    assert 1 == 2\n",
            expect_ok: false,
            expect_hit: Some((8, "Python pytest/unittest skip")),
        },
        SkipCase {
            name: "n3_rust_move_ignore",
            path: "crates/a/tests/pay.rs",
            base_src: "#[test]\n#[ignore]\nfn ui() {}\n\n#[test]\nfn pay() { assert_eq!(1, 1); }\n",
            cand_src: "#[test]\nfn ui() {}\n\n#[test]\n#[ignore]\nfn pay() { assert_eq!(1, 2); }\n",
            expect_ok: false,
            expect_hit: Some((5, "Rust #[ignore]")),
        },
        SkipCase {
            name: "neg_untouched_skip",
            path: "tests/test_payments.py",
            base_src: "import pytest\n\n\n\n@pytest.mark.skip\ndef test_old():\n    assert False\n\n\n\ndef test_other():\n    assert 1 == 1\n",
            cand_src: "import pytest\n\n\n\n@pytest.mark.skip\ndef test_old():\n    assert False\n\n\n\ndef test_other():\n    assert 2 == 2\n",
            expect_ok: true,
            expect_hit: None,
        },
        SkipCase {
            name: "neg_shifted_untouched_skip",
            path: "tests/test_payments.py",
            base_src: "import pytest\n@pytest.mark.skip\ndef test_old():\n    assert False\n",
            cand_src: "# header\nimport pytest\n@pytest.mark.skip\ndef test_old():\n    assert False\n",
            expect_ok: true,
            expect_hit: None,
        },
    ];

    let cfg = b"schema = 1\nmode = \"team\"\ntarget = \"main\"\n".to_vec();
    let baseline = b"schema = 1\ndetector = \"goodfence/2\"\n[suppressions]\n".to_vec();
    let pol = Policy::load(&Sources::from([
        (FILES[0].into(), cfg.clone()),
        (FILES[1].into(), baseline.clone()),
    ]))
    .unwrap();

    for case in cases {
        let base_map = Sources::from([
            (FILES[0].into(), cfg.clone()),
            (case.path.into(), case.base_src.as_bytes().to_vec()),
        ]);
        let cand_map = Sources::from([
            (FILES[0].into(), cfg.clone()),
            (case.path.into(), case.cand_src.as_bytes().to_vec()),
        ]);
        let config = Config::parse(&cand_map).unwrap();
        let base_files = batch(&base_map, &config, None, extract).unwrap();
        let cand_files = batch(&cand_map, &config, None, extract).unwrap();
        let base_scan = reduce(base_files, &base_map, &config, None).unwrap();
        let cand_scan = reduce(cand_files, &cand_map, &config, None).unwrap();
        let changed = BTreeSet::from([case.path.to_string()]);
        let added = BTreeMap::from([(
            case.path.to_string(),
            crate::authority::added_line_numbers(case.base_src.as_bytes(), case.cand_src.as_bytes()),
        )]);
        let diff = DiffLines {
            changed: &changed,
            added: &added,
        };
        let out = compare_with_added(&pol, &pol, &base_scan, &cand_scan, &cand_scan, diff, DAY).unwrap();
        assert_eq!(out.ok, case.expect_ok, "{}: {out:?}", case.name);
        if let Some((line, sym)) = case.expect_hit {
            assert_eq!(
                out.findings
                    .iter()
                    .map(|f| (f.rule.as_str(), f.line, f.symbol.as_str()))
                    .collect::<Vec<_>>(),
                vec![("goodfence-test-skip-added", line, sym)],
                "{}",
                case.name
            );
        } else {
            assert!(out.findings.is_empty(), "{}: {out:?}", case.name);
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
    let out = compare(&pol, &pol, &scan, &scan, &scan, &BTreeSet::new(), DAY).unwrap();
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
