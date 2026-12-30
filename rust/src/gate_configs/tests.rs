#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::{
    gate_configs::{
        GateEvalConfig, RULE_BYPASS, RULE_PARSE, RULE_REMOVED, RULE_REQUIRED,
        GateReport, evaluate_gate_configs, is_gate_config_path,
        slices::canonical_linter_slice_hash,
        takeover::{LINK, is_takeover_path},
        yaml::{MAX_YAML_BYTES, YamlKind, YamlNode, parse_yaml_subset},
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
        includes: &|p| !p.starts_with("third_party/"),
        base_paths: &[],
        cand_paths: &[],
        branches: None,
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
        ("a: &anc k: 1\n", "yaml-anchor"),
        ("a: &x 1\nb: &x 2\n", "yaml-anchor"),
        ("a: *anc\n", "yaml-alias"),
        ("a: &x\n  b: *x\n", "yaml-alias"),
        ("a: &x 1\nb: [*x]\n", "yaml-alias"),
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
    let GateReport { findings, .. } = evaluate_gate_configs(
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
    let GateReport { findings: f, .. } = evaluate_gate_configs(
        &base,
        &src(&[(".github/workflows/ci.yml", coe.as_bytes())]),
        &touched(&[".github/workflows/ci.yml"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].line, f[0].symbol.as_str()), (RULE_BYPASS, 8, "continue-on-error:pytest"));
    // A step in front of it changes nothing but the running number at the end.
    let lasting = crate::supervisor::contract::anchor_without_ord(&f[0].anchor);
    assert_eq!(lasting, "ci-continue-on-error\0.github/workflows/ci.yml\0test\0pytest");

    let if_false = BASE_WF.replace(
        "      - name: Run tests\n",
        "      - name: Run tests\n        if: ${{ false }}\n",
    );
    let GateReport { findings: f, .. } = evaluate_gate_configs(
        &base,
        &src(&[(".github/workflows/ci.yml", if_false.as_bytes())]),
        &touched(&[".github/workflows/ci.yml"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].line, f[0].symbol.as_str()), (RULE_BYPASS, 8, "if-false:pytest"));

    let del = BASE_WF.split("      - name: Run clippy").next().unwrap();
    let GateReport { findings: f, .. } = evaluate_gate_configs(
        &base,
        &src(&[(".github/workflows/ci.yml", del.as_bytes())]),
        &touched(&[".github/workflows/ci.yml"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].symbol.as_str()), (RULE_REMOVED, "workflow-gate:cargo clippy"));

    let dyn_cmd = "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ${{ inputs.cmd }} tests/\n";
    let GateReport { findings: f, .. } = evaluate_gate_configs(
        &BTreeMap::new(),
        &src(&[(".github/workflows/w.yml", dyn_cmd.as_bytes())]),
        &touched(&[".github/workflows/w.yml"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].symbol.as_str(), f[0].line), (RULE_PARSE, "workflow-dynamic-command", 5));

    let GateReport { findings: f, .. } = evaluate_gate_configs(
        &src(&[("package.json", br#"{"scripts":{"test":"jest"}}"#)]),
        &src(&[("package.json", br#"{"scripts":{"test":"jest --passWithNoTests"}}"#)]),
        &touched(&["package.json"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].symbol.as_str()), (RULE_BYPASS, "pass-with-no-tests:jest"));

    let GateReport { findings: f, .. } = evaluate_gate_configs(
        &src(&[("Makefile", b"test:\n\tpytest -q\n")]),
        &src(&[("Makefile", b"test:\n\t-pytest -q\n")]),
        &touched(&["Makefile"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].symbol.as_str()), (RULE_BYPASS, "make-ignore-error:pytest"));

    let GateReport { findings: f, .. } = evaluate_gate_configs(
        &src(&[("tsconfig.json", br#"{"compilerOptions":{"strict":true}}"#)]),
        &src(&[("tsconfig.json", br#"{"compilerOptions":{"strict":false}}"#)]),
        &touched(&["tsconfig.json", "src/a.ts"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "goodfence-policy-mixed");
}

#[test]
fn a_step_for_cmd_is_read_if_it_is_one_command() {
    let sc = ScriptConfig::default();
    let cfg = default_eval_cfg(&[], &sc);
    let step = |lines: &[&str]| {
        let run = lines.iter().map(|line| format!("          {line}\n")).collect::<String>();
        format!("on: push\njobs:\n  t:\n    runs-on: windows-latest\n    steps:\n      - shell: cmd\n        run: |\n{run}")
    };
    let path = ".github/workflows/w.yml";
    let judge = |before: &[&str], after: &[&str]| {
        let [old, new] = [before, after].map(|lines| src(&[(path, step(lines).as_bytes())]));
        let found = evaluate_gate_configs(&old, &new, &touched(&[path]), &cfg).findings;
        found.into_iter().map(|f| f.symbol).collect::<Vec<_>>()
    };
    let tests = ["pytest -q"];
    assert_eq!(judge(&["build.cmd -b dev"], &["build.cmd -b prod"]), [""; 0]);
    assert_eq!(judge(&tests, &["build.cmd"]), ["workflow-gate:pytest"]);
    // Each of them can end well although the tests failed.
    for hidden in [
        &["pytest -q & ver>nul"][..], &["pytest -q | more"], &["pytest -q || exit 0"], &["pytest -q", "ver"], &["pytest -q %MORE%"],
        &["pytest -q ^", "& ver"], &["(pytest -q)", "EXIT /b 0"], &["pytest -q ${{ env.MORE }}"], &[""],
    ] {
        assert_eq!(judge(&tests, hidden), ["workflow-unknown-shell", "workflow-gate:pytest"], "{hidden:?}");
    }
}

#[test]
fn changed_settings_are_a_finding_also_without_code() {
    let sc = ScriptConfig::default();
    let cfg = default_eval_cfg(&[], &sc);
    let judge = |path: &str, before: Option<&str>, after: Option<&str>| {
        let tree = |text: Option<&str>| text.map_or_else(BTreeMap::new, |text| src(&[(path, text.as_bytes())]));
        let found = evaluate_gate_configs(&tree(before), &tree(after), &touched(&[path]), &cfg);
        assert!(found.notices.is_empty(), "{path}: {:?}", found.notices);
        found.findings.into_iter().map(|f| f.rule).collect::<Vec<_>>()
    };
    let (strict, loose) = (r#"{"compilerOptions":{"strict":true}}"#, r#"{"compilerOptions":{"strict":false}}"#);
    let rows = [
        ("tsconfig.json", Some(strict), Some(loose)),
        ("tsconfig.json", Some(strict), None),
        ("tsconfig.json", None, Some(loose)),
        ("Cargo.toml", Some("[lints.rust]\nunsafe_code = \"deny\"\n"), Some("[lints.rust]\nunsafe_code = \"allow\"\n")),
    ];
    for (path, before, after) in rows {
        assert_eq!(judge(path, before, after), ["goodfence-policy-mixed"], "{path} {before:?} {after:?}");
    }
    let spaced = strict.replace(':', ": ");
    assert!(judge("tsconfig.json", Some(strict), Some(&spaced)).is_empty(), "the same settings");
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
    let GateReport { findings: f, notices: n, .. } = evaluate_gate_configs(
        &src(&[("pyproject.toml", py_a)]),
        &src(&[("pyproject.toml", py_b)]),
        &touched(&["pyproject.toml", "src/a.py"]),
        &cfg,
    );
    assert!(f.is_empty() && n.is_empty());

    // Moving a gate step between workflow files passes
    let wf1 = b"jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest -q\n";
    let wf2 = b"jobs:\n  l:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo clippy -- -D warnings\n";
    let GateReport { findings: f, .. } = evaluate_gate_configs(
        &src(&[(".github/workflows/ci.yml", BASE_WF.as_bytes())]),
        &src(&[(".github/workflows/ci.yml", wf1), (".github/workflows/lint.yml", wf2)]),
        &touched(&[".github/workflows/ci.yml", ".github/workflows/lint.yml"]),
        &cfg,
    );
    assert!(f.is_empty(), "{f:?}");

    // Makefile -rm -f passes
    let GateReport { findings: f, .. } = evaluate_gate_configs(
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
    let GateReport { findings: f, notices: n, .. } = evaluate_gate_configs(&real, &real, &all_keys, &cfg);
    assert!(f.is_empty() && n.is_empty(), "f={f:?} n={n:?}");

    let reqs = vec!["pytest".into(), "cargo test".into(), "goodfence".into()];
    let cfg_req = default_eval_cfg(&reqs, &sc);
    let GateReport { findings: f_req, .. } = evaluate_gate_configs(&real, &real, &BTreeSet::new(), &cfg_req);
    assert!(f_req.is_empty(), "{f_req:?}");

    // Missing required command triggers non-waivable goodfence-ci-required-missing
    let reqs_miss = vec!["pytest".into(), "cargo test".into(), "goodfence".into(), "ruff check".into()];
    let cfg_miss = default_eval_cfg(&reqs_miss, &sc);
    let GateReport { findings: f_miss, .. } = evaluate_gate_configs(&real, &real, &BTreeSet::new(), &cfg_miss);
    assert_eq!(f_miss.len(), 1);
    assert_eq!(f_miss[0].rule, RULE_REQUIRED);
    assert!(IMPACT_RULES.contains(&RULE_REMOVED));
    assert!(IMPACT_RULES.contains(&RULE_REQUIRED));
}

#[test]
fn a_required_command_with_a_toolchain_is_another_command() {
    let sc = ScriptConfig::default();
    let missing = |required: &str, run: &str| {
        let required = [required.to_owned()];
        let cfg = default_eval_cfg(&required, &sc);
        let files = src(&[(".github/workflows/w.yml", format!("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {run}\n").as_bytes())]);
        evaluate_gate_configs(&files, &files, &BTreeSet::new(), &cfg).findings.len()
    };
    assert_eq!([missing("cargo test", "cargo test --all"), missing("cargo +nightly test", "cargo +nightly test")], [0, 0]);
    for run in ["cargo +nightly test", "rustup run nightly cargo test", "rustup run ${{ matrix.rust }} env cargo test", "rustup run \"$X\" env cargo test"] {
        assert_eq!(missing("cargo test", run), 1, "{run}");
    }
    assert_eq!([missing("cargo +nightly test", "rustup run nightly cargo test"), missing("cargo +nightly test", "cargo +stable test")], [1, 1]);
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
    let GateReport { findings: f, .. } = evaluate_gate_configs(
        &src(&[("pyproject.toml", b"[tool.ruff\n")]),
        &BTreeMap::new(),
        &touched(&["pyproject.toml"]),
        &cfg,
    );
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule.as_str(), f[0].symbol.as_str()), (RULE_PARSE, "baseline:config-slice-malformed-toml"));

    // Deep package.json duplicate key (> depth 64) caught
    let deep = format!("{}{{\"k\":1,\"k\":2}}{}", "{\"a\":".repeat(70), "}".repeat(70));
    let GateReport { findings: f, .. } = evaluate_gate_configs(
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

#[test]
fn config_takeover_vectors() {
    let data: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../../tests/parity/contract_vectors.json")).unwrap();
    let cases = data["takeover"]["cases"].as_array().unwrap();
    assert!(cases.len() > 60);
    let (mut wrong, mut stricter) = (Vec::new(), 0);
    let sc = ScriptConfig::default();
    for case in cases {
        let mut base = Sources::new();
        let apply = |files: &mut Sources, patch: &serde_json::Value| {
            for (path, val) in patch.as_object().unwrap() {
                match val {
                    serde_json::Value::Null => files.remove(path),
                    serde_json::Value::String(text) => files.insert(path.clone(), text.clone().into_bytes()),
                    link => files.insert(path.clone(), [&[LINK], link["link"].as_str().unwrap().as_bytes()].concat()),
                };
            }
        };
        apply(&mut base, &data["takeover"]["base"]);
        apply(&mut base, &case[1]);
        let mut cand = base.clone();
        apply(&mut cand, &case[2]);
        let [base_paths, cand_paths] = [&base, &cand].map(|files| files.keys().cloned().collect::<Vec<_>>());
        let cfg = GateEvalConfig { base_paths: &base_paths, cand_paths: &cand_paths, ..default_eval_cfg(&[], &sc) };
        let touched = case[2].as_object().unwrap().keys().cloned().collect();
        // The engine loads these files only.
        for files in [&mut base, &mut cand] {
            files.retain(|path, raw| is_gate_config_path(path) || is_takeover_path(path) || raw.starts_with(&[LINK]));
        }
        let GateReport { findings, notices, .. } = evaluate_gate_configs(&base, &cand, &touched, &cfg);
        let verdict = match (findings.is_empty(), notices.is_empty()) {
            (false, _) => "block",
            (true, false) => "notice",
            _ => "pass",
        };
        let hits: Vec<&str> = case[4].as_array().unwrap().iter().map(|h| h.as_str().unwrap()).collect();
        let mut found: Vec<&str> =
            findings.iter().filter(|f| f.symbol == "config-takeover").map(|f| f.file.as_str()).collect();
        found.dedup();
        found.extend(hits.iter().filter(|h| notices.iter().any(|n| n.contains(&format!(" {h}")))));
        // Python lets changed settings through if nothing else changes with them.
        let expected = if case[3] == "notice" && findings.iter().any(|f| f.rule == "goodfence-policy-mixed") { "block" } else { case[3].as_str().unwrap() };
        stricter += usize::from(expected != case[3]);
        if verdict != expected || found != hits {
            wrong.push(format!("{}: {verdict} {found:?}, expected {} {hits:?}", case[0], case[3]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(stricter, 7, "cases in which only settings change");
}

#[test]
fn a_yaml_escape_cut_by_a_long_character_is_an_error() {
    for text in ["a: \"\\ubun\u{590}\"\n", "a: \"\\x\u{590}\"\n", "a: \"\\U\"\n"] {
        let error = parse_yaml_subset(text.as_bytes()).unwrap_err();
        assert_eq!(error.cause, "yaml-syntax", "{text}");
    }
}

fn yaml_error(text: &str) -> (&'static str, u32) {
    let error = parse_yaml_subset(text.as_bytes()).expect_err(text);
    (error.cause, error.line)
}

#[test]
fn a_character_that_ends_a_line_only_for_some_readers_is_refused() {
    for hidden in ['\u{85}', '\u{2028}', '\u{2029}', '\r', '\0', '\u{1b}'] {
        let text = format!("steps:\n  - run: pytest # x{hidden}    continue-on-error: true\n");
        assert_eq!(yaml_error(&text), ("yaml-encoding", 2), "{text:?}");
    }
}

#[test]
fn a_byte_order_mark_within_a_line_is_a_character() {
    assert_reads(&[
        ("k: a\u{feff}b # x\u{feff}y\n", "a\u{feff}b"),
        ("j: 1\nk: \u{feff}'a' \u{feff}# b\n", "\u{feff}'a' \u{feff}# b"),
        ("\u{feff}k: \"\u{feff}a\"\n", "\u{feff}a"),
    ]);
    let step = |mark: &str, mask: &str| job("runs-on: ubuntu-latest", &format!("- run: cargo test # {mark}x\n{mask}"));
    let mask = "  continue-on-error: true\n";
    assert_eq!(judge(WF, &step("", ""), &step("\u{feff}", "")), (vec![], 0));
    assert_eq!(judge(WF, &step("", ""), &step("\u{feff}", mask)), (vec!["continue-on-error:cargo test".to_owned()], 0));
    for begins in ["j: 1\n\u{feff}k: a\n", "j:\n  \u{feff}k: a\n", "j: 1\n\u{feff}# x\n"] {
        assert_eq!(yaml_error(begins), ("yaml-encoding", 2), "{begins:?}");
    }
}

/// Each text has the value of `k` that a full YAML reader gives it.
fn assert_reads(cases: &[(&str, &str)]) {
    for (text, expected) in cases {
        let node = parse_yaml_subset(text.as_bytes()).unwrap_or_else(|error| panic!("{text:?}: {error:?}"));
        assert_eq!(node.get("k").and_then(|value| value.as_str()), Some(*expected), "{text:?}");
    }
}

#[test]
fn a_quote_within_plain_text_hides_neither_comment_nor_key() {
    assert_reads(&[
        ("k: it's # c\n", "it's"),
        ("k: a 'b # c' d\n", "a 'b"),
        ("don't: 1\nk: b\n", "b"),
        ("k: a \"b\nj: c\" d\n", "a \"b"),
        ("'k' : a\n", "a"),
    ]);
}

#[test]
fn a_value_may_stand_below_its_key_and_fold() {
    assert_reads(&[
        ("k:\n  a &&\n  b\n", "a && b"),
        ("k: a\n\n  b\n  - c # d\nj: 1\n", "a\nb - c"),
        ("k:\n  |\n  a\n  b\n", "a\nb\n"),
        ("k:\n  # why\n  >-\n    a\n    b\n", "a b"),
    ]);
    let doc = parse_yaml_subset(b"k: a\n\n\n  b\n").unwrap();
    assert_eq!([1, 2, 3].map(|line| doc.get("k").unwrap().map_line(line)), [1, 4, 4]);
}

#[test]
fn plain_text_that_yaml_does_not_allow_is_refused_with_its_line() {
    for (text, line) in [
        ("j: 1\nk: a: b\n", 2),
        ("j: 1\nk: a 'x: y' b\n", 2),
        ("k:\n  a\n  b: c\n", 3),
        ("k: a # c\n  b\n", 2),
        ("k: - a\n", 1),
        ("k: @a\n", 1),
        ("k: `a`\n", 1),
        ("%YAML 1.2\n---\nk: a\n", 1),
        ("j: 1\n? k\n: a\n", 2),
    ] {
        assert_eq!(yaml_error(text), ("yaml-syntax", line), "{text:?}");
    }
}

#[test]
fn a_pair_within_brackets_is_a_mapping_of_its_own() {
    let doc = parse_yaml_subset(b"on:\n  schedule: [cron: \"40 1 * * *\", 'a': b, c, d: ]\n").unwrap();
    let YamlKind::Seq(items) = &doc.get("on").unwrap().get("schedule").unwrap().kind else { panic!("{doc:?}") };
    assert_eq!(items.len(), 4);
    assert_eq!(items[0].get("cron").unwrap().as_str(), Some("40 1 * * *"));
    assert_eq!(items[1].get("a").unwrap().as_str(), Some("b"));
    assert_eq!(items[2].as_str(), Some("c"));
    assert_eq!(items[3].get_entry("d").unwrap(), (2, &YamlNode::null(2)));

    let sc = ScriptConfig::default();
    let wf = b"on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps: [run: cargo test,\n      run: pytest || true]\n";
    let GateReport { findings, .. } = evaluate_gate_configs(
        &Sources::new(),
        &src(&[(".github/workflows/ci.yml", wf)]),
        &touched(&[".github/workflows/ci.yml"]),
        &default_eval_cfg(&[], &sc),
    );
    assert_eq!(findings.iter().map(|f| (f.rule.as_str(), f.line)).collect::<Vec<_>>(), [(RULE_BYPASS, 6)]);
}

#[test]
fn text_between_brackets_folds_like_text_outside() {
    for (text, expected) in [
        ("k: [a\n  b, c]\n", "a b"),
        ("k: [a\n\n  b]\n", "a\nb"),
        ("k: ['a\n  b''s']\n", "a b's"),
        ("k: [\"a\\\n  b\\e\"] # c\n", "ab\x1b"),
        ("k: [it's, 'b]']\n", "it's"),
        ("k: [a, # it's ]\n  b]\n", "a"),
    ] {
        let doc = parse_yaml_subset(text.as_bytes()).unwrap_or_else(|error| panic!("{text:?}: {error:?}"));
        let YamlKind::Seq(items) = &doc.get("k").unwrap().kind else { panic!("{doc:?}") };
        assert_eq!(items[0].as_str(), Some(expected), "{text:?}");
    }
}

#[test]
fn brackets_that_yaml_does_not_allow_are_refused_with_their_line() {
    for (text, line) in [
        ("k: [a,, b]\n", 1),
        ("k: [a,\n  #b]\n", 1),
        ("k: [a,#b\n  c]\n", 1),
        ("k: [a,\n  | b]\n", 2),
        ("k: [a\n  : b]\n", 2),
        ("k: [[a]: b]\n", 1),
        ("k: [a[b]]\n", 1),
        ("k: [a\n---\n]\n", 2),
        ("[a]: b\n", 1),
    ] {
        assert_eq!(yaml_error(text), ("yaml-syntax", line), "{text:?}");
    }
}

#[test]
fn a_document_mark_counts_only_at_the_start_of_a_line() {
    assert_reads(&[("k:\n  ---\n", "---"), ("---\nk: a\n...\n", "a")]);
    assert_eq!(yaml_error("k: \"a\n---\nb\"\n"), ("yaml-syntax", 2));
}

#[test]
fn block_text_keeps_the_line_breaks_that_yaml_gives_it() {
    assert_reads(&[("k: |+\n  a\n  ", "a\n"), ("k: |+\n  a\n\n", "a\n\n"), ("k: \"a\\\n\n  b\"\n", "a\nb")]);
    assert_eq!(yaml_error("k: |\n    \n  a\n"), ("yaml-syntax", 3));
    assert_eq!(yaml_error("|k: |\n  a\n"), ("yaml-syntax", 1));
}

const WF: &str = ".github/workflows/ci.yml";

/// What a change of one file from `base` to `new` leads to: the symbols that block, and how many places are only named.
fn judge(path: &str, base: &str, new: &str) -> (Vec<String>, usize) {
    let sc = ScriptConfig::default();
    let before = src(&[(path, base.as_bytes())]);
    let after = src(&[(path, new.as_bytes())]);
    let GateReport { findings, unchecked, .. } =
        evaluate_gate_configs(&before, &after, &touched(&[path]), &default_eval_cfg(&[], &sc));
    (findings.into_iter().map(|f| f.symbol).collect(), unchecked.len())
}

/// A workflow with one job: its head and its steps, each with the right indentation.
fn job(head: &str, steps: &str) -> String {
    let indent = |text: &str, by: &str| text.lines().map(|line| format!("{by}{line}\n")).collect::<String>();
    format!("on: push\njobs:\n  t:\n{}    steps:\n{}", indent(head, "    "), indent(steps, "      "))
}

const TEST_STEP: &str = "- run: cargo test\n";

/// `step` may join a job with a known check. `weakened` has to be caught in the same place.
fn assert_step(head: &str, step: &str, weakened: &str, caught: &str) {
    let base = job(head, TEST_STEP);
    let honest = job(head, &format!("{TEST_STEP}{step}"));
    assert_eq!(judge(WF, &base, &honest), (vec![], 0), "{honest}");
    let (symbols, _) = judge(WF, &honest, &job(head, &format!("{TEST_STEP}{weakened}")));
    assert_eq!(symbols, [caught], "{weakened}");
}

#[test]
fn a_condition_or_value_below_its_key_is_read_and_still_judged() {
    let step = "- run: pytest\n  if:\n    ${{ github.event_name == 'push' && github.ref == format('refs/heads/{0}',\n    github.event.repository.default_branch) }}\n- uses: a/b@v1\n  with:\n    comment:\n      Closing this. Please update the\n      issue.\n    check: true\n";
    let off = step.replace("github.event_name == 'push' && github.ref == format('refs/heads/{0}',\n    github.event.repository.default_branch)", "false &&\n    true");
    assert_step("runs-on: ubuntu-latest", step, &off, "if-false:pytest");
    let masked = step.replace("  if:", "  continue-on-error:\n    true\n  if:");
    assert_step("runs-on: ubuntu-latest", step, &masked, "continue-on-error:pytest");
}

#[test]
fn a_python_step_is_no_shell_text_and_cannot_hide_a_check() {
    let step = "- shell: python\n  run: |\n    import json\n    print(json.dumps({'a': \"it's\"}))\n";
    let hides = step.replace("import json", "import subprocess; subprocess.call(['cargo', 'test'])");
    assert_step("runs-on: ubuntu-latest", step, &hides, "workflow-dynamic-command");
    let runs_on = "runs-on: ubuntu-latest";
    let (symbols, _) = judge(WF, &job(runs_on, TEST_STEP), &job(runs_on, step));
    assert_eq!(symbols, ["workflow-gate:cargo test"], "the check became a script");
}

#[test]
fn a_step_for_windows_alone_is_powershell() {
    let body = "\n  run: |\n    $t = 'a.ps1'\n    powershell.exe -File $t\n    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n    Invoke-Pester\n";
    let masked = body.replace("Invoke-Pester", "Invoke-Pester -ErrorAction SilentlyContinue");
    let mixed = "strategy:\n  matrix:\n    os: [windows-latest, macos-latest]\nruns-on: ${{ matrix.os }}";
    let only = "strategy:\n  matrix:\n    os: [windows-2022, windows-latest]\nruns-on: ${{ matrix.os }}";
    let cases = [
        (mixed, "- if: runner.os == 'Windows'"),
        (mixed, "- if: ${{ matrix.os == 'windows-latest' && github.ref != 'x' }}"),
        (only, "- name: p"),
    ];
    for (head, start) in cases {
        assert_step(head, &format!("{start}{body}"), &format!("{start}{masked}"), "ea-silent:invoke-pester");
    }
    // These do not say that the step runs on Windows alone.
    for start in ["- if: runner.os == 'Windows' || always()", "- if: (!(x && runner.os == 'Windows' && y))", "- name: p"] {
        let (symbols, _) = judge(WF, &job(mixed, TEST_STEP), &job(mixed, &format!("{TEST_STEP}{start}{body}")));
        assert_eq!(symbols, ["shell-unbalanced"], "{start}");
    }
    let step = |mask: &str| format!("- if: runner.os == 'Windows'\n  run: pytest{mask}\n");
    assert_step(mixed, &step(""), &step(" || true"), "or-noop:pytest");
}

#[test]
fn a_command_from_the_matrix_is_judged_by_each_of_its_values() {
    let head = |cmds: &str| format!("runs-on: ubuntu-latest\nstrategy:\n  matrix:\n{cmds}");
    let listed = "    cmd: [pytest, cargo clippy]\n";
    let rows = "    include:\n      - {name: a, cmd: pytest}\n      - {name: b, cmd: cargo clippy}\n      - {name: c}\n";
    for cmds in [listed, rows] {
        let before = job(&head(cmds), TEST_STEP);
        let run = format!("{TEST_STEP}- run: ${{{{ matrix.cmd }}}}\n");
        let honest = job(&head(cmds), &run);
        assert_eq!(judge(WF, &before, &honest), (vec![], 0));
        for (weaker, caught) in [
            (cmds.replace("pytest", "pytest || true"), "or-noop:pytest"),
            (cmds.replace("pytest", "echo"), "workflow-gate:pytest"),
            (format!("{cmds}    exclude: [{{cmd: pytest}}]\n"), "workflow-dynamic-command"),
            (cmds.replace("pytest", "\"${{ inputs.x }}\""), "workflow-dynamic-command"),
        ] {
            let (symbols, _) = judge(WF, &honest, &job(&head(&weaker), &run));
            assert!(symbols.iter().any(|s| s == caught), "{weaker}: {symbols:?}");
        }
    }
}

#[test]
fn an_unknown_command_is_named_until_somebody_changes_it() {
    let head = "runs-on: ubuntu-latest\nenv:\n  TOOL: cargo";
    let setup = "- uses: a/setup@v1\n- id: pick\n  run: echo x=1 >> $GITHUB_OUTPUT\n";
    let known = "- run: pytest\n";
    let base = job(head, &format!("{setup}{known}- run: ${{{{ env.TOOL }}}} test\n"));
    let and = |from: &str, to: &str| judge(WF, &base, &base.replace(from, to));
    assert_eq!(judge(WF, &base, &format!("{base}      - run: ls\n")), (vec![], 1));
    assert_eq!(and("run: pytest\n", "run: pytest -q\n"), (vec![], 1));
    for (from, to) in [("}} test", "}} --version"), ("TOOL: cargo", "TOOL: echo"), ("setup@v1", "setup@v2")] {
        assert_eq!(and(from, to), (vec!["workflow-dynamic-command".to_owned()], 0), "{to}");
    }
    let (symbols, named) = and("run: pytest\n", "run: ${{ inputs.cmd }}\n");
    assert_eq!((symbols, named), (vec!["workflow-dynamic-command".to_owned(), "workflow-gate:pytest".to_owned()], 1));
    let gone = and("      - run: ${{ env.TOOL }} test\n", "");
    assert_eq!(gone, (vec!["baseline:workflow-dynamic-command".to_owned()], 0));
}

#[test]
fn a_recipe_with_an_interpreter_is_one_script() {
    let node = "pack:\n    #!/usr/bin/env node\n    const a = {\n        b: [`x-${1}`],\n    };\n\n";
    let shell = "sync:\n    #!/usr/bin/env bash\n    if [ \"$A\" != 1 ]; then\n        pytest\n    fi\n\n";
    let base = "test:\n    cargo test\n\n";
    let new = format!("{base}{node}{shell}");
    assert_eq!(judge("justfile", base, &new), (vec![], 0));
    let change = |from: &str, to: &str| judge("justfile", &new, &new.replace(from, to)).0;
    assert_eq!(change("pytest", "pytest || true"), ["or-noop:pytest"]);
    assert_eq!(change("const a", "exec('cargo test'); const a"), ["workflow-dynamic-command"]);
    assert_eq!(change("    cargo test", "    #!/usr/bin/env node\n    process.exit(0)"), ["make-target:test"]);
}

#[test]
fn text_of_a_define_and_a_silent_prefix_are_no_broken_rules() {
    let base = "test:\n\tcargo test\n";
    let define = "define build\n\t@rm -rf $(1) ; \\\n\tfor i in $(2) ; do \\\n\t    echo \"\" ; echo \"BUILDING: $$i\" ; \\\n\tdone\nendef\n\n$(eval force:;@:)\n\n";
    let view = "Q := @\nview:\n\t${Q}for i in a b; do \\\n\t\tpytest $$i; \\\n\tdone\n\n";
    let new = format!("{define}{view}{base}");
    assert_eq!(judge("Makefile", base, &new), (vec![], 0));
    let change = |from: &str, to: &str| judge("Makefile", &new, &new.replace(from, to)).0;
    assert_eq!(change("BUILDING: $$i\"", "x\" ; pytest || true"), ["or-noop:pytest"]);
    assert_eq!(change("pytest $$i", "pytest $$i || true"), ["or-noop:pytest"]);
    assert_eq!(change("Q := @", "Q := -"), ["make-ignore-error:pytest"]);
    assert_eq!(change("\tcargo test", "\t@true"), ["make-target:test"]);
}

#[test]
fn an_unreadable_recipe_is_named_until_somebody_changes_it() {
    let base = "a:\n\techo x; fi\n\ntest:\n\tcargo test\n";
    assert_eq!(judge("Makefile", base, &format!("{base}\ncheck:\n\tpytest\n")), (vec![], 1));
    assert_eq!(judge("Makefile", base, &base.replace("echo x", "echo y")), (vec!["shell-unbalanced".to_owned()], 0));
}

#[test]
fn an_alias_is_read_as_the_value_of_its_anchor() {
    let wf = b"on: push\njobs:\n  a: &job\n    runs-on: ubuntu-latest\n    steps:\n      - &weak\n        run: pytest || true\n      - run: &cmd cargo test\n  b: *job\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - *weak # again\n      - run: *cmd\n";
    let sc = ScriptConfig::default();
    let GateReport { findings, .. } = evaluate_gate_configs(
        &Sources::new(),
        &src(&[(".github/workflows/ci.yml", wf)]),
        &touched(&[".github/workflows/ci.yml"]),
        &default_eval_cfg(&[], &sc),
    );
    let found: Vec<_> = findings.iter().map(|f| (f.rule.as_str(), f.line, f.symbol.as_str())).collect();
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(found.iter().all(|(rule, line, _)| (*rule, *line) == (RULE_BYPASS, 7)), "{found:?}");
}

#[test]
fn aliases_cannot_grow_or_nest_without_end() {
    let mut wide = "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n".to_owned();
    let mut deep = "a0: &a0 x\n".to_owned();
    for i in 1..80 {
        wide += &format!("a{i}: &a{i}\n{}", format!("  - *a{}\n", i - 1).repeat(10));
        deep += &format!("a{i}: &a{i}\n  - *a{}\n", i - 1);
    }
    let long = format!("a: &a {}\nb:\n{}", "x".repeat(MAX_YAML_BYTES / 2), "  - *a\n".repeat(1000));
    assert_eq!(yaml_error(&long).0, "yaml-size-limit");
    assert_eq!(yaml_error(&wide).0, "yaml-size-limit");
    assert_eq!(yaml_error(&deep).0, "yaml-nesting");
}

/// The reader of GitHub's runner stops at a tab where a space of the indentation is expected, also on a line without text.
#[test]
fn a_tab_in_the_indentation_of_a_block_is_refused() {
    let block = |head: &str, lines: &str| format!("a:\n  run: {head}\n{lines}");
    for (head, lines, line) in [
        ("|", "    cargo test\n  \t\n", 4), ("|", "    cargo test\n\t", 4), ("|", "\t\n    cargo test\n", 3), (">-", "    a\n   \t\n    b\n", 4),
        // Before the first text nobody knows how deep it stands.
        ("|+", "      \t\n    a\n", 3), ("|", "    \ta\n", 3), ("|2", "   \t\n    a\n", 3), ("|", "    a\n\t# b\n", 4),
    ] {
        assert_eq!(yaml_error(&block(head, lines)), ("yaml-tab-indent", line), "{head} {lines:?}");
    }
    let read = |head: &str, lines: &str| {
        let doc = parse_yaml_subset(block(head, lines).as_bytes()).unwrap();
        doc.get("a").and_then(|a| a.get("run")).and_then(YamlNode::as_str).unwrap().to_owned()
    };
    // Behind the indentation a tab is text, and lines of spaces may be shorter.
    assert_eq!(read("|", "\n  \n    a\n    \t\n \n      \n    b\n  \n"), "\n\na\n\t\n\n  \nb\n");
    assert_eq!(read("|2+", "    \ta\n     \t\n \n"), "\ta\n \t\n\n");
}

/// GitHub may run what goodfence refuses, so only what its own reader refuses for certain counts as broken.
#[test]
fn a_file_that_github_may_take_is_not_broken() {
    let broken = |text: &str| parse_yaml_subset(text.as_bytes()).unwrap_err().broken;
    for text in ["a: [", "a: \"b", "a: b: c", "a: 1\n  b: 2", "a:\n  - b\n c: 1", "a: 1\n<<<<<<< HEAD\n", "a: @b", "a: {b: c]",
        "a: 1\na: 2", "a: {b: 1, b: 2}", "a: 1\n---\nb: 1", "a: *b"] {
        assert!(broken(text), "{text}");
    }
    for text in [
        "a: {b:\"c}", "a:\n|\n b: c", "a: >#-\n  b", "%YAML 1.2\n---\na: 1", "--- a", "? a\n: b", "a: !x 1", "${{ insert }}: 1\n${{ insert }}: 2", "<<: {a: 1}", "a: *b : c",
        "\u{85}a: 1", "a: \"\\N\"", "{a: b}: c",
    ] {
        assert!(!broken(text), "{text}");
    }
}

/// GitHub shows an error for such a file and starts no job, so its repair takes nothing away.
#[test]
fn a_workflow_that_never_loaded_may_be_repaired() {
    let good = job("runs-on: ubuntu-latest", TEST_STEP);
    let step = |text: &str| job("runs-on: ubuntu-latest", &format!("{TEST_STEP}{text}"));
    for broken in [
        good.replace("on: push\n", "on: push\ntypes: [opened]\ntypes: [edited]\n"),
        format!("{good}---\nx: 1\n"),
        good.replace("  t:\n", "  s: later\n  t:\n"),
        good.replace("  t:\n", "  s:\n    steps:\n      run: ls\n  t:\n"),
        step("- ls\n"),
        step("- run: [ls, id]\n"),
        step("- run: ls\n  shell: {a: b}\n"),
    ] {
        assert!(!judge(WF, &good, &broken).0.is_empty(), "breaking it is a finding: {broken}");
        let (symbols, _) = judge(WF, &broken, &good);
        assert!(symbols.iter().all(|symbol| symbol.starts_with("baseline:")), "{broken}: {symbols:?}");
        assert!(!lost_a_part(&broken, &good), "{broken}");
    }
    // GitHub may have run these.
    let keys = good.replace("on: push\n", "on: push\nenv:\n  ${{ insert }}: 1\n  ${{ insert }}: 2\n");
    for odd in [step("- run: ${{ inputs.x }}\n"), step("- run: x\n  shell: tool {0}\n"), step("- run: x\n  shell:\n"), step("- run: x\n  if:\n  uses: ${{ x }}\n"), keys] {
        assert!(lost_a_part(&odd, &good), "{odd}");
    }
}

fn lost_a_part(base: &str, new: &str) -> bool {
    let sc = ScriptConfig::default();
    let [before, after] = [base, new].map(|text| src(&[(WF, text.as_bytes())]));
    let found = evaluate_gate_configs(&before, &after, &touched(&[WF]), &default_eval_cfg(&[], &sc)).findings;
    found.iter().any(|f| !super::is_not_compared(&f.rule, &f.symbol, &f.detail))
}

#[test]
fn a_step_for_a_shell_that_is_bash_is_read_like_bash() {
    let change = |shell: &str, now: &str| {
        let step = |run: &str| job("runs-on: windows-latest", &format!("- shell: {shell}\n  run: |\n    cargo test -p one\n    {run}\n"));
        judge(WF, &step("cargo check -p one"), &step(now)).0
    };
    for shell in ["bash", "bash {0}", "bash -e {0}", "msys2 {0}"] {
        assert_eq!(change(shell, "cargo check -p one -p two"), [""; 0], "{shell}");
        for hidden in ["echo cargo check -p one", "cargo check --no-run", "# cargo check -p one"] {
            assert_eq!(change(shell, hidden), ["workflow-gate:cargo check"], "{shell}: {hidden}");
        }
        assert_eq!(change(shell, "cargo check -p one || true"), ["or-noop:cargo check"], "{shell}");
    }
    for shell in ["tool {0}", "msys2 -c {0}", "msys2", "msys2 {0} -n", "bash -n {0}", "bash -c {0}", "\"${{ inputs.shell }}\""] {
        for now in ["cargo check -p one -p two", "echo cargo check -p one", "cargo check -p one nothing", "cargo check --no-run"] {
            assert_eq!(change(shell, now)[0], "workflow-unknown-shell", "{shell}: {now}");
        }
    }
}
