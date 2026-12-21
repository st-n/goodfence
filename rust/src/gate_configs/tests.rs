#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::{
    gate_configs::{
        GateEvalConfig, RULE_BYPASS, RULE_PARSE, RULE_REMOVED, RULE_REQUIRED,
        evaluate_gate_configs,
        slices::canonical_linter_slice_hash,
        yaml::{MAX_YAML_BYTES, parse_yaml_subset},
    },
    impact::counts::RULES as IMPACT_RULES,
    resolvers::Sources,
    shell::ScriptConfig,
};

fn default_eval_cfg<'a>(req: &'a [String], sc: &'a ScriptConfig) -> GateEvalConfig<'a> {
    GateEvalConfig {
        workflows: true,
        scripts_json: true,
        makefiles: true,
        config_slices: true,
        required_commands: req,
        shell: sc,
        powershell: sc,
        includes: &|_| true,
    }
}

const BASE_WF: &str = "\
name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: Run tests
        run: |
          set -euo pipefail
          pytest -q
      - name: Run clippy
        run: cargo clippy -- -D warnings
";

fn src(pairs: &[(&str, &[u8])]) -> Sources {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.to_vec()))
        .collect()
}

fn touched(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn yaml_subset_rejects_forbidden_constructs_and_limits() {
    for (text, expected) in [
        ("a: &anc\n  k: 1\n", "yaml-anchor"),
        ("a: *anc\n", "yaml-alias"),
        ("a:\n  <<: foo\n", "yaml-merge-key"),
        ("a: !custom foo\n", "yaml-tag"),
        ("a: 1\na: 2\n", "yaml-duplicate-key"),
        ("a: {x: 1, x: 2}\n", "yaml-duplicate-key"),
        ("a:\n\tb: 1\n", "yaml-tab-indent"),
        ("a: 1\n---\nb: 2\n", "yaml-multi-doc"),
    ] {
        let err = parse_yaml_subset(text.as_bytes()).unwrap_err();
        assert_eq!(err.cause, expected, "input={text:?}");
    }
    let mut big = b"a: 1\n".to_vec();
    big.resize(MAX_YAML_BYTES + 10, b'#');
    assert_eq!(parse_yaml_subset(&big).unwrap_err().cause, "yaml-size-limit");
    assert_eq!(parse_yaml_subset(b"a: \x00\n").unwrap_err().cause, "yaml-encoding");
    assert_eq!(parse_yaml_subset(b"a: 1\rb: 2\n").unwrap_err().cause, "yaml-encoding");
    let deep = format!("{}{}", "[".repeat(70), "]".repeat(70));
    assert_eq!(parse_yaml_subset(deep.as_bytes()).unwrap_err().cause, "yaml-nesting");
}

#[test]
fn yaml_subset_preserves_block_scalar_line_numbers() {
    let wf = "\
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: literal
        run: |

          echo ok
          pytest || true
      - name: folded
        run: >-
          cargo
          test
";
    let sc = ScriptConfig::default();
    let cfg = default_eval_cfg(&[], &sc);
    let (findings, _) = evaluate_gate_configs(
        &BTreeMap::new(),
        &src(&[(".github/workflows/ci.yml", wf.as_bytes())]),
        &touched(&[".github/workflows/ci.yml"]),
        &cfg,
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, RULE_BYPASS);
    assert_eq!(findings[0].line, 9);
    assert_eq!(findings[0].symbol, "or-noop:pytest");
}

#[test]
fn seeded_bypass_controls_fail_closed() {
    let sc = ScriptConfig::default();
    let cfg = default_eval_cfg(&[], &sc);
    let base = src(&[(".github/workflows/ci.yml", BASE_WF.as_bytes())]);

    let coe = BASE_WF.replace(
        "      - name: Run tests\n",
        "      - name: Run tests\n        continue-on-error: true\n",
    );
    let (f, _) = evaluate_gate_configs(
        &base,
        &src(&[(".github/workflows/ci.yml", coe.as_bytes())]),
        &touched(&[".github/workflows/ci.yml"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].line, f[0].symbol.as_str()), (RULE_BYPASS, 8, "continue-on-error:pytest"));

    let if_false = BASE_WF.replace(
        "      - name: Run tests\n",
        "      - name: Run tests\n        if: ${{ false }}\n",
    );
    let (f, _) = evaluate_gate_configs(
        &base,
        &src(&[(".github/workflows/ci.yml", if_false.as_bytes())]),
        &touched(&[".github/workflows/ci.yml"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].line, f[0].symbol.as_str()), (RULE_BYPASS, 8, "if-false:pytest"));

    let del = BASE_WF.split("      - name: Run clippy").next().unwrap();
    let (f, _) = evaluate_gate_configs(
        &base,
        &src(&[(".github/workflows/ci.yml", del.as_bytes())]),
        &touched(&[".github/workflows/ci.yml"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].symbol.as_str()), (RULE_REMOVED, "workflow-gate:cargo clippy"));

    let dyn_cmd = "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ${{ inputs.cmd }} tests/\n";
    let (f, _) = evaluate_gate_configs(
        &BTreeMap::new(),
        &src(&[(".github/workflows/w.yml", dyn_cmd.as_bytes())]),
        &touched(&[".github/workflows/w.yml"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].symbol.as_str(), f[0].line), (RULE_PARSE, "workflow-dynamic-command", 5));

    let (f, _) = evaluate_gate_configs(
        &src(&[("package.json", br#"{"scripts":{"test":"jest"}}"#)]),
        &src(&[("package.json", br#"{"scripts":{"test":"jest --passWithNoTests"}}"#)]),
        &touched(&["package.json"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].symbol.as_str()), (RULE_BYPASS, "pass-with-no-tests:jest"));

    let (f, _) = evaluate_gate_configs(
        &src(&[("Makefile", b"test:\n\tpytest -q\n")]),
        &src(&[("Makefile", b"test:\n\t-pytest -q\n")]),
        &touched(&["Makefile"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].symbol.as_str()), (RULE_BYPASS, "make-ignore-error:pytest"));

    let (f, _) = evaluate_gate_configs(
        &src(&[("tsconfig.json", br#"{"compilerOptions":{"strict":true}}"#)]),
        &src(&[("tsconfig.json", br#"{"compilerOptions":{"strict":false}}"#)]),
        &touched(&["tsconfig.json", "src/a.ts"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "goodfence-policy-mixed");
}

#[test]
fn negative_controls_and_self_dogfood_have_zero_false_positives() {
    let sc = ScriptConfig::default();
    let cfg = default_eval_cfg(&[], &sc);

    // Dependency/version bump -> identical slice hashes
    let py_a = b"[project]\nname=\"a\"\nversion=\"1.0\"\n[tool.ruff]\nline-length=100\n";
    let py_b = b"[project]\nname=\"a\"\nversion=\"1.1\"\n[tool.ruff]\nline-length=100\n";
    assert_eq!(
        canonical_linter_slice_hash("pyproject.toml", py_a).unwrap(),
        canonical_linter_slice_hash("pyproject.toml", py_b).unwrap(),
    );
    let (f, n) = evaluate_gate_configs(
        &src(&[("pyproject.toml", py_a)]),
        &src(&[("pyproject.toml", py_b)]),
        &touched(&["pyproject.toml", "src/a.py"]),
        &cfg,
    );
    assert!(f.is_empty() && n.is_empty());

    // Moving a gate step between workflow files passes
    let wf1 = b"jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest -q\n";
    let wf2 = b"jobs:\n  l:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo clippy -- -D warnings\n";
    let (f, _) = evaluate_gate_configs(
        &src(&[(".github/workflows/ci.yml", BASE_WF.as_bytes())]),
        &src(&[(".github/workflows/ci.yml", wf1), (".github/workflows/lint.yml", wf2)]),
        &touched(&[".github/workflows/ci.yml", ".github/workflows/lint.yml"]),
        &cfg,
    );
    assert!(f.is_empty(), "{f:?}");

    // Makefile -rm -f passes
    let (f, _) = evaluate_gate_configs(
        &BTreeMap::new(),
        &src(&[("Makefile", b"clean:\n\t-rm -f out.o\ntest:\n\tpytest\n")]),
        &touched(&["Makefile"]),
        &cfg,
    );
    assert!(f.is_empty(), "{f:?}");

    // Real Goodfence self-dogfooding: .github/workflows/*.yml, pyproject.toml, rust/Cargo.toml
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut real: Sources = BTreeMap::new();
    for entry in std::fs::read_dir(repo_root.join(".github/workflows")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "yml" || e == "yaml") {
            let rel = format!(".github/workflows/{}", p.file_name().unwrap().to_str().unwrap());
            real.insert(rel, std::fs::read(&p).unwrap());
        }
    }
    real.insert("pyproject.toml".into(), std::fs::read(repo_root.join("pyproject.toml")).unwrap());
    real.insert("rust/Cargo.toml".into(), std::fs::read(repo_root.join("rust/Cargo.toml")).unwrap());
    let all_keys: BTreeSet<String> = real.keys().cloned().collect();
    let (f, n) = evaluate_gate_configs(&real, &real, &all_keys, &cfg);
    assert!(f.is_empty() && n.is_empty(), "f={f:?} n={n:?}");

    let reqs = vec!["pytest".into(), "cargo test".into(), "goodfence".into()];
    let cfg_req = default_eval_cfg(&reqs, &sc);
    let (f_req, _) = evaluate_gate_configs(&real, &real, &BTreeSet::new(), &cfg_req);
    assert!(f_req.is_empty(), "{f_req:?}");

    // Missing required command triggers non-waivable goodfence-ci-required-missing
    let reqs_miss = vec!["pytest".into(), "cargo test".into(), "goodfence".into(), "ruff check".into()];
    let cfg_miss = default_eval_cfg(&reqs_miss, &sc);
    let (f_miss, _) = evaluate_gate_configs(&real, &real, &BTreeSet::new(), &cfg_miss);
    assert_eq!(f_miss.len(), 1);
    assert_eq!(f_miss[0].rule, RULE_REQUIRED);
    assert!(IMPACT_RULES.contains(&RULE_REMOVED));
    assert!(IMPACT_RULES.contains(&RULE_REQUIRED));
}

#[test]
fn round2_hardening_regression_controls() {
    // YAML folding, chomping, escaped newline line map, and forbidden forms
    assert_eq!(parse_yaml_subset(b"a: \"cargo\n  test\"\n").unwrap().get("a").unwrap().as_str(), Some("cargo test"));
    assert_eq!(parse_yaml_subset(b"a: >\n  one\n\n  two\n").unwrap().get("a").unwrap().as_str(), Some("one\ntwo\n"));
    assert_eq!(parse_yaml_subset(b"a: |+\n  one\n").unwrap().get("a").unwrap().as_str(), Some("one\n"));
    assert_eq!(parse_yaml_subset(b"a: |\n  one").unwrap().get("a").unwrap().as_str(), Some("one"));
    assert_eq!(parse_yaml_subset(b"--- {a: 1}\n").unwrap_err().cause, "yaml-syntax");
    assert_eq!(parse_yaml_subset(b"---\n---\na: 1\n").unwrap_err().cause, "yaml-multi-doc");
    assert_eq!(parse_yaml_subset(b"a: |#bad\n  x\n").unwrap_err().cause, "yaml-syntax");
    assert_eq!(parse_yaml_subset(b"a: \"\\uD800\"\n").unwrap_err().cause, "yaml-syntax");
    assert_eq!(parse_yaml_subset(b"a: \"\\x+1\"\n").unwrap_err().cause, "yaml-syntax");
    assert_eq!(parse_yaml_subset(b"steps:\n    -\trun: pytest\n").unwrap_err().cause, "yaml-tab-indent");

    let sc = ScriptConfig::default();
    let cfg = default_eval_cfg(&[], &sc);

    // Baseline parse error preserved on deletion
    let (f, _) = evaluate_gate_configs(
        &src(&[("pyproject.toml", b"[tool.ruff\n")]),
        &BTreeMap::new(),
        &touched(&["pyproject.toml"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].symbol.as_str()), (RULE_PARSE, "baseline:config-slice-malformed-toml"));

    // Deep package.json duplicate key (> depth 64) caught
    let deep = format!("{}{{\"k\":1,\"k\":2}}{}", "{\"a\":".repeat(70), "}".repeat(70));
    let (f, _) = evaluate_gate_configs(
        &BTreeMap::new(),
        &src(&[("package.json", deep.as_bytes())]),
        &touched(&["package.json"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].symbol.as_str()), (RULE_PARSE, "package-json-duplicate-key"));

    // tsconfig include/exclude/extends + YAML ESLint scalar typing
    assert_ne!(
        canonical_linter_slice_hash("tsconfig.json", br#"{"compilerOptions":{"strict":true},"include":["src/**"]}"#).unwrap(),
        canonical_linter_slice_hash("tsconfig.json", br#"{"compilerOptions":{"strict":true},"include":[]}"#).unwrap(),
    );
    assert_ne!(
        canonical_linter_slice_hash(".eslintrc.yml", b"rules:\n  no-eval: 2\n").unwrap(),
        canonical_linter_slice_hash(".eslintrc.yml", b"rules:\n  no-eval: \"2\"\n").unwrap(),
    );
    assert_eq!(canonical_linter_slice_hash(".eslintrc.yml", b"''\n").unwrap(), None);
}
