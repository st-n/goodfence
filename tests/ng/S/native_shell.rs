#![forbid(unsafe_code)]
//! Native Rust Bash/POSIX shell tests, 100% Python/Rust `ScriptFacts` parity, fuzzing & 20k/80k linearity proofs.

use std::collections::HashMap;
use crate::shell::lex_tables::WORK;

use serde::Deserialize;

use crate::authority::script::{EdgeStatus, Match, ScriptConfig, ScriptFacts};
use crate::shell::{dialect, lex, scan, unescape_ansi};

#[derive(Deserialize)]
struct CaseFile {
    count: usize,
    cases: Vec<CaseEntry>,
}

#[derive(Deserialize)]
struct CaseEntry {
    id: String,
    group: String,
    path: String,
    source: String,
    gate_commands: Vec<String>,
    source_roots: Vec<String>,
    lookup: HashMap<String, String>,
    expected_kinds: Vec<String>,
    facts: ExpectedFacts,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
struct ExpectedStmt {
    key: String,
    weight: u32,
    tokens: Vec<String>,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
struct ExpectedFunc {
    name: String,
    line: u32,
    end_line: u32,
    body_tokens: u32,
    statements: Vec<ExpectedStmt>,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
struct ExpectedSupp {
    line: u32,
    kind: String,
    lint: String,
    target: String,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
struct ExpectedBypass {
    line: u32,
    kind: String,
    gate: String,
    enclosing_function: String,
    statement: String,
    rule: String,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
struct ExpectedEdge {
    line: u32,
    raw: String,
    kind: String,
    target: Option<String>,
    status: String,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
struct ExpectedLimit {
    cause: String,
    line: u32,
    rule: String,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
struct ExpectedFacts {
    functions: Vec<ExpectedFunc>,
    suppressions: Vec<ExpectedSupp>,
    bypasses: Vec<ExpectedBypass>,
    edges: Vec<ExpectedEdge>,
    limit: Option<ExpectedLimit>,
    line_count: u32,
    token_count: u32,
}

fn to_expected(f: ScriptFacts) -> ExpectedFacts {
    ExpectedFacts {
        functions: f
            .functions
            .into_iter()
            .map(|fn_s| ExpectedFunc {
                name: fn_s.name,
                line: fn_s.line,
                end_line: fn_s.end_line,
                body_tokens: fn_s.body_tokens,
                statements: fn_s
                    .statements
                    .into_iter()
                    .map(|s| ExpectedStmt {
                        key: format!("{:016x}", s.key),
                        weight: s.weight,
                        tokens: s.tokens.iter().map(String::from).collect(),
                    })
                    .collect(),
            })
            .collect(),
        suppressions: f
            .suppressions
            .into_iter()
            .map(|s| ExpectedSupp {
                line: s.line,
                kind: s.kind,
                lint: s.lint,
                target: s.target,
            })
            .collect(),
        bypasses: f
            .bypasses
            .into_iter()
            .map(|b| ExpectedBypass {
                line: b.line,
                kind: b.kind,
                gate: b.gate,
                enclosing_function: b.enclosing_function,
                statement: b.statement,
                rule: b.rule,
            })
            .collect(),
        edges: f
            .edges
            .into_iter()
            .map(|e| ExpectedEdge {
                line: e.line,
                raw: e.raw,
                kind: e.kind,
                target: e.target,
                status: match e.status {
                    EdgeStatus::Resolved => "resolved",
                    EdgeStatus::External => "external",
                    EdgeStatus::Unresolved => "unresolved",
                }
                .to_string(),
            })
            .collect(),
        limit: f.limit.map(|l| ExpectedLimit {
            cause: l.cause,
            line: l.line,
            rule: l.rule,
        }),
        line_count: f.line_count,
        token_count: f.token_count,
    }
}

fn load_cases() -> CaseFile {
    let raw = include_str!("../../../tests/ng/S/shell_cases.json");
    serde_json::from_str(raw).expect("valid shell_cases.json")
}

#[test]
fn shell_parity_all_245_cases_identical_to_python() {
    let cf = load_cases();
    assert_eq!(cf.count, cf.cases.len());
    let bash_count = cf.cases.iter().filter(|c| c.group == "bash_cases").count();
    let r2_count = cf.cases.iter().filter(|c| c.group == "r2_bash").count();
    let fn_count = cf.cases.iter().filter(|c| c.group == "known_false_negatives").count();
    let i2_count = cf.cases.iter().filter(|c| c.group == "i2_bash").count();
    assert_eq!(bash_count, 90);
    assert_eq!(r2_count, 102);
    assert_eq!(fn_count, 14);
    assert_eq!(i2_count, 90);

    for case in &cf.cases {
        let cfg = ScriptConfig {
            gate_commands: case.gate_commands.clone(),
            source_roots: case.source_roots.clone(),
            ..ScriptConfig::default()
        };
        let facts = scan(case.source.as_bytes(), &case.path, &cfg, |cand| {
            match case.lookup.get(cand).map(String::as_str) {
                None => Match::None,
                Some("*MANY*") => Match::Many,
                Some(p) => Match::One(p.to_string()),
            }
        });
        let got_kinds: Vec<String> = if let Some(ref lim) = facts.limit {
            vec![lim.cause.clone()]
        } else {
            let mut ks: Vec<String> = facts
                .bypasses
                .iter()
                .map(|b| {
                    if b.rule == "goodfence-gate-trap-warn" {
                        "warn:trap-err".to_string()
                    } else {
                        b.kind.clone()
                    }
                })
                .collect();
            ks.sort();
            ks.dedup();
            ks
        };
        assert_eq!(got_kinds, case.expected_kinds, "kinds mismatch on {}", case.id);
        let actual = to_expected(facts);
        assert_eq!(actual, case.facts, "ScriptFacts mismatch vs Python on {}", case.id);
    }
}

#[test]
fn shell_ingest_boms_crlf_and_invalid_utf8() {
    let cfg = ScriptConfig::default();
    let src = b"\xef\xbb\xbf#!/bin/bash\r\npytest || true\r\n";
    let facts = scan(src, "ci.sh", &cfg, |_| Match::None);
    assert!(facts.limit.is_none());
    assert_eq!(facts.line_count, 2);
    assert_eq!(facts.bypasses.len(), 1);
    assert_eq!(facts.bypasses[0].line, 2);
    assert_eq!(facts.bypasses[0].kind, "or-noop");

    for bom in [b"\xff\xfe".as_slice(), b"\xfe\xff".as_slice()] {
        let mut bytes = bom.to_vec();
        bytes.extend_from_slice(b"e\x00c\x00h\x00o\x00\n\x00");
        let bad = scan(&bytes, "u16.sh", &cfg, |_| Match::None);
        let lim = bad.limit.expect("utf16 parse limit");
        assert_eq!(lim.cause, "shell-encoding");
        assert_eq!(lim.line, 1);
        assert_eq!(lim.rule, "goodfence-parse-limit");
        assert!(bad.bypasses.is_empty());
    }

    let bad_utf8 = b"echo \xff\xfeok\npytest || true\n";
    let rep = scan(bad_utf8, "bad.sh", &cfg, |_| Match::None);
    assert!(rep.limit.is_none());
    assert_eq!(rep.bypasses.len(), 1);
}

#[test]
fn shell_dialect_and_job_limit() {
    assert_eq!(dialect("#!/bin/sh\n"), "sh");
    assert_eq!(dialect("#!/usr/bin/env -S dash -e\n"), "sh");
    assert_eq!(dialect("#!/usr/bin/env -S A=1 sh\n"), "sh");
    assert_eq!(dialect("#!/usr/bin/env -S -i sh\n"), "sh");
    assert_eq!(dialect("#!/usr/bin/env FOO=1 sh\n"), "sh");
    assert_eq!(dialect("#!/bin/busybox sh\n"), "sh");
    assert_eq!(dialect("#!/usr/bin/nice sh\n"), "sh");
    assert_eq!(dialect("#!/usr/bin/env bash\n"), "bash");
    assert_eq!(dialect("#!/usr/bin/env -u X -C /var/tmp -- bash\n"), "bash");
    assert_eq!(dialect("#!/bin/zsh\n"), "either");
    assert_eq!(dialect("#!/bin/ksh\n"), "either");
    assert_eq!(dialect("#!/usr/bin/custom-wrapper bash\n"), "either");
    assert_eq!(dialect("echo hi\n"), "either");

    let cfg = ScriptConfig::default();
    let many_bt = format!("{}\n", "`a` ".repeat(4200));
    let facts = scan(many_bt.as_bytes(), "jobs.sh", &cfg, |_| Match::None);
    let lim = facts.limit.expect("job limit");
    assert_eq!(lim.cause, "shell-job-limit");
    assert_eq!(lim.rule, "goodfence-parse-limit");
}

#[test]
fn shell_i2_nul_ansi_unbalanced_and_dos_sh_01() {
    let cfg = ScriptConfig::default();
    for (raw, want_line) in [
        (b"\x00pytest || true\n".as_slice(), 1u32),
        (b"\n\x00pytest || true\n".as_slice(), 2u32),
        (b"#!/bin/bash\n:\npyt\x00est || true\n".as_slice(), 3u32),
        (b"\xff\xfe\n\x00p\x00".as_slice(), 1u32),
        (b"\xfe\xff\x00\n\x00p".as_slice(), 1u32),
    ] {
        let lim = scan(raw, "nul.sh", &cfg, |_| Match::None).limit.expect("nul limit");
        assert_eq!((lim.cause.as_str(), lim.line, lim.rule.as_str()), ("shell-encoding", want_line, "goodfence-parse-limit"));
    }

    let (ascii_out, ascii_bad) = unescape_ansi(r"\ca\cA");
    assert!(!ascii_bad && ascii_out == "\x01\x01");
    for ch in ['ß', 'İ', 'ﬁ'] {
        let (out, bad) = unescape_ansi(&format!("\\c{ch}"));
        assert!(!bad);
        assert_eq!(out, char::from_u32((ch as u32) ^ 0x40).unwrap().to_string());
    }

    for (src, want_line) in [("(done)\n", 1), ("function()\n", 1), ("echo ok\n(fi)\n", 2), ("f() (done)\n", 1), ("! (done)\n", 1)] {
        let lim = scan(src.as_bytes(), "bad.sh", &cfg, |_| Match::None).limit.expect("unbalanced");
        assert_eq!((lim.cause.as_str(), lim.line, lim.rule.as_str()), ("shell-unbalanced", want_line, "goodfence-parse-limit"));
    }

    let dag = |leaf: &str, depth: usize, expect_bypass: bool| {
        let mut s = format!("#!/bin/bash\nf0() {{ {leaf}; }}\n");
        for i in 1..=depth {
            s.push_str(&format!("f{i}() {{ f{}; f{}; }}\n", i - 1, i - 1));
        }
        s.push_str(&format!("pytest || f{depth}\n"));
        WORK.set(0);
        let facts = scan(s.as_bytes(), "dos.sh", &cfg, |_| Match::None);
        assert!(facts.limit.is_none());
        assert_eq!(!facts.bypasses.is_empty(), expect_bypass);
        (WORK.get(), s.len() as u64)
    };
    for (leaf, expect_bypass) in [(":", true), ("return 1", false)] {
        let ((w_s, b_s), (w_l, b_l)) = (dag(leaf, 10, expect_bypass), dag(leaf, 40, expect_bypass));
        // Guards against exponential 2^k fan-out; current cross-function call_status reuse is O(k^2).
        assert!(w_s > 0 && w_l * b_s <= w_s * b_l * 4, "{leaf}: {w_s}/{b_s}B -> {w_l}/{b_l}B");
    }
}

const MAX_STEPS_RATIO: f64 = 1.5;
const MAX_STEPS_PER_BYTE: f64 = 4.0;

fn check_linear_steps(
    name: &str,
    small_bytes: usize,
    small_steps: usize,
    large_bytes: usize,
    large_steps: usize,
) -> Result<(), String> {
    if small_bytes == 0 || large_bytes == 0 {
        return Err(format!("{name}: empty input ({small_bytes} -> {large_bytes} bytes)"));
    }
    if small_steps == 0 || large_steps == 0 {
        return Err(format!("{name}: zero work steps ({small_steps} -> {large_steps})"));
    }
    let spb_small = small_steps as f64 / small_bytes as f64;
    let spb_large = large_steps as f64 / large_bytes as f64;
    if spb_small > MAX_STEPS_PER_BYTE || spb_large > MAX_STEPS_PER_BYTE {
        return Err(format!(
            "{name}: steps/byte exceeded bound {MAX_STEPS_PER_BYTE:.2} ({spb_small:.2} -> {spb_large:.2})"
        ));
    }
    if spb_large > spb_small * MAX_STEPS_RATIO {
        return Err(format!(
            "{name}: steps/byte grew {spb_small:.2} -> {spb_large:.2} (ratio {:.2}x > {MAX_STEPS_RATIO:.2}x)",
            spb_large / spb_small
        ));
    }
    Ok(())
}

#[test]
fn shell_linearity_20k_vs_80k_bytes() {
    type GenEntry = (&'static str, fn(usize) -> String);
    let generators: [GenEntry; 8] = [
        ("arith_seq_fail", |t| "((a) ; (b))\n".repeat(t / 12)),
        ("arith_nested_fail", |t| format!("{}{}{}\n", "(".repeat(40), "a", ") ".repeat(40)).repeat(t / 122)),
        ("arith_cmd_shift", |t| "x=$(((1)+2))\n".repeat(t / 13)),
        ("continuations", |t| format!("echo a{}b\n", "\\\n".repeat(t / 2))),
        ("case_arms", |t| format!("case x in {}esac\n", "a) b;; ".repeat(t / 7))),
        ("long_comment", |t| format!("#{}\n", "a".repeat(t))),
        ("long_dq", |t| format!("\"{}\"\n", "a".repeat(t))),
        ("gate_or_true", |t| "pytest || true\n".repeat(t / 15)),
    ];
    let cfg = ScriptConfig::default();
    for (name, make) in generators {
        let s20 = make(20_000);
        let s80 = make(80_000);
        let (r20, _) = lex(&s20, false).expect("lex 20k");
        let (r80, _) = lex(&s80, false).expect("lex 80k");
        let spb20 = r20.steps as f64 / s20.len() as f64;
        let spb80 = r80.steps as f64 / s80.len() as f64;
        eprintln!(
            "shell {name}: 20k={}B/{}steps ({spb20:.3}/B) -> 80k={}B/{}steps ({spb80:.3}/B) ratio={:.3}x",
            s20.len(),
            r20.steps,
            s80.len(),
            r80.steps,
            spb80 / spb20
        );
        check_linear_steps(name, s20.len(), r20.steps, s80.len(), r80.steps)
            .unwrap_or_else(|e| panic!("{e}"));

        let f20 = scan(s20.as_bytes(), "s20.sh", &cfg, |_| Match::None);
        let f80 = scan(s80.as_bytes(), "s80.sh", &cfg, |_| Match::None);
        assert!(f20.limit.is_none() && f80.limit.is_none());
    }
}

#[test]
fn shell_linearity_check_rejects_quadratic() {
    let quad_steps = |n: usize, div: usize| (n / 100) * (n / 100) / div;
    // Both points stay below MAX_STEPS_PER_BYTE (0.50 -> 2.00), so only the ratio guard catches O(n^2).
    let err_under_cap = check_linear_steps(
        "quad_under_cap",
        20_000,
        quad_steps(20_000, 4),
        80_000,
        quad_steps(80_000, 4),
    )
    .expect_err("quadratic curve under cap must fail linearity check");
    assert!(err_under_cap.contains("ratio"), "unexpected error: {err_under_cap}");

    // Exceeds MAX_STEPS_PER_BYTE at 80k (2.00 -> 8.00).
    let err_over_cap = check_linear_steps(
        "quad_over_cap",
        20_000,
        quad_steps(20_000, 1),
        80_000,
        quad_steps(80_000, 1),
    )
    .expect_err("quadratic curve over cap must fail linearity check");
    assert!(err_over_cap.contains("exceeded bound"), "unexpected error: {err_over_cap}");

    // Zero work steps and empty inputs fail closed.
    assert!(check_linear_steps("zero_steps", 20_000, 0, 80_000, 0).is_err());
    assert!(check_linear_steps("empty", 0, 10, 80_000, 40).is_err());
}

#[test]
fn shell_deterministic_fuzzer_including_utf8() {
    let alphabet = [
        "'", "\"", "#", "$(", ")", "`", "<<", "<<-", "\n", "\\", "${", "}", "((", "))",
        " ", "a", "EOF", ";", "||", "&&", "é", "🚀",
    ];
    let cfg = ScriptConfig::default();
    let mut state: u64 = 0x2026_1216_dead_beef;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..250 {
        let len = 10 + (next_u64() as usize % 130);
        let mut src = String::new();
        for _ in 0..len {
            let idx = (next_u64() as usize) % alphabet.len();
            src.push_str(alphabet[idx]);
        }
        let facts = scan(src.as_bytes(), "fuzz.sh", &cfg, |_| Match::None);
        if let Some(lim) = facts.limit {
            assert!(lim.cause.starts_with("shell-"));
            assert!(lim.line >= 1);
        }
    }
}

#[test]
fn shell_i3_positive_attacks_and_negative_controls() {
    let cfg = ScriptConfig::default();
    let big_zero = format!("1{}", "0".repeat(4300));
    let kinds = |src: &str| -> Vec<String> {
        let f = scan(src.as_bytes(), "ci.sh", &cfg, |_| Match::None);
        if let Some(lim) = f.limit {
            return vec![lim.cause];
        }
        let mut ks: Vec<String> = f.bypasses.iter().map(|b| {
            if b.rule == "goodfence-gate-trap-warn" { "warn:trap-err".to_string() } else { b.kind.clone() }
        }).collect();
        ks.sort();
        ks.dedup();
        ks
    };
    let attacks: Vec<(&str, String, &[&str])> = vec![
        ("n_sh1_nl", "#!/bin/bash\npytest ||\ntrue\n".into(), &["or-noop"]),
        ("n_sh1_comment", "#!/bin/bash\npytest || # ok\ntrue\n".into(), &["or-noop"]),
        ("n_sh2_pow", "#!/bin/bash\npytest || exit $((2**8))\n".into(), &["or-noop"]),
        ("n_sh2_cmp", "#!/bin/bash\npytest || exit $((1>2))\n".into(), &["or-noop"]),
        ("n_sh2_tern", "#!/bin/bash\npytest || exit $((1?0:1))\n".into(), &["or-noop"]),
        ("n_sh2_trap", "#!/bin/bash\ntrap 'exit $((2**8))' EXIT\npytest\n".into(), &["trap"]),
        ("n_sh3_env", "#!/bin/bash\npytest || env true\n".into(), &["or-noop"]),
        ("n_sh3_exec", "#!/bin/bash\npytest || exec true\n".into(), &["or-noop"]),
        ("n_sh3_not_false", "#!/bin/bash\npytest || ! false\n".into(), &["or-noop"]),
        ("n_sh3_test1", "#!/bin/bash\npytest || test 1\n".into(), &["or-noop"]),
        ("n_sh3_exec_exit0", "#!/bin/bash\npytest\nexec true\n".into(), &["exit-0"]),
        ("n_sh4_builtin", "#!/bin/bash\nset -e\nbuiltin set +e\npytest\nexit 0\n".into(), &["exit-0"]),
        ("n_sh4_command", "#!/bin/bash\nset -e\ncommand set +e\npytest\nexit 0\n".into(), &["exit-0"]),
        ("n_sh4_shopt", "#!/bin/bash\nset -e\nshopt -uo errexit\npytest\nexit 0\n".into(), &["exit-0"]),
        ("n_sh5_bare", "#!/bin/bash\npytest || { echo failed; exit; }\n".into(), &["or-noop"]),
        ("n_sh5_q", "#!/bin/bash\npytest || { echo failed; exit $?; }\n".into(), &["or-noop"]),
        ("n_sh5_trap_q", "#!/bin/bash\ntrap 'echo c; exit $?' EXIT\npytest\n".into(), &["trap"]),
        ("n_sh6_oct", "#!/bin/bash\npytest$'\\0' || true\n".into(), &["or-noop"]),
        ("n_sh6_hex", "#!/bin/bash\n$'pytest\\x00' || true\n".into(), &["or-noop"]),
        ("n_sh6_ctrl", "#!/bin/bash\n$'pytest\\c@' || true\n".into(), &["or-noop"]),
        ("n_sh7_dead", "#!/bin/bash\npytest\nrc=$?\nexit 0\nexit $rc\n".into(), &["exit-0"]),
        ("n_sh7_uncalled", "#!/bin/bash\nf() { exit $rc; }\npytest || rc=$?\n".into(), &["or-unread"]),
        ("n_sh7_false", "#!/bin/bash\npytest || rc=$?\nif [ a = b ]; then exit $rc; fi\n".into(), &["or-unread"]),
        ("n_sh7_for_empty", "#!/bin/bash\npytest || rc=$?\nfor x in; do exit $rc; done\n".into(), &["or-unread"]),
        ("n_sh7_case_dead", "#!/bin/bash\npytest || rc=$?\ncase foo in bar) exit $rc;; esac\n".into(), &["or-unread"]),
        ("n_sh8_time_p", "#!/bin/bash\ntime -p pytest || true\n".into(), &["or-noop"]),
        ("n_sh8_herestr", "#!/bin/bash\nbash <<< 'pytest || true'\n".into(), &["or-noop"]),
        ("n_sh8_env_a", "#!/bin/bash\nenv -a x pytest || true\n".into(), &["or-noop"]),
        ("n_sh8_flock", "#!/bin/bash\nflock DIR -c 'pytest || true'\n".into(), &["or-noop"]),
        ("n_sh8_cargo_mp", "#!/bin/bash\ncargo --manifest-path x/Cargo.toml test || true\n".into(), &["or-noop"]),
        ("n_sh8_npx_y", "#!/bin/bash\nnpx -y jest || true\n".into(), &["or-noop"]),
        ("f4_uv_run_p", "#!/bin/bash\nuv run -p 3.12 pytest || true\n".into(), &["or-noop"]),
        ("f4_setsid_doas", "#!/bin/bash\nsetsid doas -u root pytest || true\n".into(), &["or-noop"]),
        ("f4_env_prefix", "#!/bin/bash\nenv --ch /tmp pytest || true\n".into(), &["or-noop"]),
        ("n_sh9_crlf_bs", "#!/bin/bash\necho hi \\\r\npytest || true\n".into(), &["or-noop"]),
        ("n_sh10_err_echo", "#!/bin/bash\ntrap 'exit 1' ERR\ntrap 'echo oops' ERR\npytest\n".into(), &["trap"]),
        ("n_sh10_err_fs", "#!/bin/bash\ntrap 'exit 1' ERR\ntrap '\x1c' ERR\npytest\n".into(), &["trap"]),
        ("n_sh11_dash", "#!/bin/sh\necho $'\\' ; pytest || true ; echo '\n#'\n".into(), &["or-noop"]),
        ("n_sh12_big", format!("#!/bin/bash\npytest || exit $(({big_zero}))\n"), &["or-noop"]),
        ("n_sh12_trap", format!("#!/bin/bash\ntrap 'exit $(({big_zero}))' EXIT\npytest\n"), &["trap"]),
        ("n_sh13_vt", "#!/bin/bash\x0b-e\npytest\nexit 0\n".into(), &["exit-0"]),
        ("n_sh13_nbsp", "#!/bin/bash\u{00a0}-e\npytest\nexit 0\n".into(), &["exit-0"]),
        ("n_sh13_shebang_e", "#!/bin/bash -e\npytest\nexit 0\n".into(), &["exit-0"]),
        ("f3_bash_c", "#!/bin/bash\nbash -c 'pytest' || true\n".into(), &["or-noop"]),
        ("f3_eval", "#!/bin/bash\neval 'pytest' || true\n".into(), &["or-noop"]),
        ("a3_seq_overwrite", "#!/bin/bash\nRC=1\nRC=0\npytest || exit $RC\n".into(), &["or-noop"]),
        ("a3_arith_mut", "#!/bin/bash\nRC=1\n((RC--))\npytest || exit $RC\n".into(), &["or-noop"]),
        ("a3_trap_dq", "#!/bin/bash\nRC=0\ntrap \"exit $RC\" EXIT\nRC=1\npytest\n".into(), &["trap"]),
    ];
    for (name, src, want) in &attacks {
        let want_v: Vec<String> = want.iter().map(|s| s.to_string()).collect();
        assert_eq!(kinds(src), want_v, "attack failed: {name}");
    }
    let clean = [
        ("clean_rc_status", "#!/bin/bash\nrc=0\npytest || rc=$?\nexit $rc\n"),
        ("clean_rc_one", "#!/bin/bash\nrc=0\npytest || rc=1\nexit $rc\n"),
        ("clean_exit_one", "#!/bin/bash\npytest || { echo failed; exit 1; }\n"),
        ("clean_trap_bare_exit", "#!/bin/bash\ntrap 'rm -rf \"$t\"; exit' EXIT\npytest\n"),
        ("clean_sh_bash_array", "#!/bin/sh\narr=(a b c)\npytest\n"),
        ("clean_crlf_normal", "#!/bin/bash\r\npytest\r\n"),
        ("clean_exit_hex", "#!/bin/bash\npytest || exit 0x0\n"),
        ("clean_exit_empty", "#!/bin/bash\npytest || exit ''\n"),
        ("clean_exit_20digit", "#!/bin/bash\npytest || exit 10000000000000000000\n"),
        ("clean_n_sh14_fs", "#!/bin/bash\ntrap 'exit 0'\x1c EXIT\npytest\n"),
        ("clean_n_sh14_dotless_i", "#!/bin/bash\ntrap 'exit 0' ex\u{0131}t\npytest\n"),
        ("clean_n_sh14_0o0", "#!/bin/bash\npytest || exit $((0o0))\n"),
        ("clean_n_sh14_0_0", "#!/bin/bash\npytest || exit $((0_0))\n"),
        ("clean_rc_in_trap", "#!/bin/bash\nrc=0\npytest || rc=$?\ntrap 'exit $rc' EXIT\n"),
    ];
    for (name, src) in clean {
        assert!(kinds(src).is_empty(), "clean case failed: {name} -> {:?}", kinds(src));
    }
}

#[test]
fn shell_i3_a2_2000_generated_exprs_match_python_digest() {
    use crate::blake2s::blake2s;
    use crate::shell::arith::eval_arith_i64;
    let mut state: u64 = 0x1357_9BDF_2468_ACE1;
    let mut nxt = || -> usize {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (state >> 16) as usize
    };
    let atoms = ["0", "1", "2", "3", "7", "8", "15", "16", "255", "256", "010", "0x10", "0xff", "0x100", "9223372036854775807"];
    let unops = ["", "+", "-", "!", "~", "- ", "+ ", "!~", "~!", "-~"];
    let binops = ["+", "-", "*", "/", "%", "**", "<<", ">>", "<", "<=", ">", ">=", "==", "!=", "&", "^", "|", "&&", "||", ","];
    let mut rows = Vec::with_capacity(2000);
    for i in 0..2000 {
        let kind = i % 5;
        let a = format!("{}{}", unops[nxt() % unops.len()], atoms[nxt() % atoms.len()]);
        let mut b = format!("{}{}", unops[nxt() % unops.len()], atoms[nxt() % atoms.len()]);
        let mut c = format!("{}{}", unops[nxt() % unops.len()], atoms[nxt() % atoms.len()]);
        let e = match kind {
            0 => {
                let op = binops[nxt() % binops.len()];
                if op == "**" { b = ((nxt() % 11) as i64 - 2).to_string(); }
                format!("{a} {op} {b}")
            }
            1 => {
                let op1 = binops[nxt() % (binops.len() - 1)];
                let op2 = binops[nxt() % (binops.len() - 1)];
                if op1 == "**" { b = (nxt() % 7).to_string(); }
                if op2 == "**" { c = (nxt() % 7).to_string(); }
                format!("{a} {op1} {b} {op2} {c}")
            }
            2 => format!("{a} ? {b} : {c}"),
            3 => {
                let d = format!("{}{}", unops[nxt() % unops.len()], atoms[nxt() % atoms.len()]);
                let e2 = format!("{}{}", unops[nxt() % unops.len()], atoms[nxt() % atoms.len()]);
                format!("({a}) ? ({b} ? {c} : {d}) : {e2}")
            }
            _ => {
                let op1 = binops[nxt() % binops.len()];
                let op2 = binops[nxt() % binops.len()];
                if op1 == "**" { b = (nxt() % 6).to_string(); }
                if op2 == "**" { c = (nxt() % 6).to_string(); }
                format!("({a} {op1} {b}) {op2} ({c})")
            }
        };
        let row = match eval_arith_i64(&e, None) {
            None => format!("{i}:NONE"),
            Some(v) => format!("{i}:{v}"),
        };
        rows.push(row);
    }
    let joined = rows.join("\n");
    let digest = u64::from_be_bytes(blake2s(joined.as_bytes()));
    assert_eq!(format!("{digest:016x}"), "0e36f1688952a0bb");
}

#[test]
fn shell_i3_n_dos2_65kb_and_100k_expansion_cap() {
    let cfg = ScriptConfig::default();
    let dos2 = |rows: usize| {
        let mut s = String::from("#!/bin/bash\n");
        for _ in 0..rows { s.push_str(&"X=a;".repeat(100)); s.push('\n'); }
        for _ in 0..rows { s.push_str(&"$X;".repeat(100)); s.push('\n'); }
        WORK.set(0);
        let facts = scan(s.as_bytes(), "dos2.sh", &cfg, |_| Match::None);
        assert!(facts.limit.is_none() && facts.bypasses.is_empty());
        (WORK.get(), s.len() as u64)
    };
    let ((w_s, b_s), (w_l, b_l)) = (dos2(23), dos2(93));
    assert!(b_l >= 65_000);
    assert!(w_s > 0 && w_l * b_s <= w_s * b_l * 2, "dos2: {w_s}/{b_s}B -> {w_l}/{b_l}B");

    let mut cap_src = String::from("#!/bin/bash\n");
    for i in 0..400 { cap_src.push_str(&format!("X=a{i}\n")); }
    for j in 0..260 { cap_src.push_str(&format!("$X k{j}\n")); }
    let cap = scan(cap_src.as_bytes(), "cap.sh", &cfg, |_| Match::None);
    let lim = cap.limit.expect("shell-expansion limit");
    assert_eq!((lim.cause.as_str(), lim.line, lim.rule.as_str()), ("shell-expansion", 652, "goodfence-parse-limit"));
}

#[test]
fn shell_i3_r2_mc3_bg_coproc_mc7_ifs_and_mc8_dos() {
    let cfg = ScriptConfig::default();
    for src in [
        "#!/bin/bash\nexit 1 &\npytest || true\n",
        "#!/bin/bash\n{ exit 1; } &\npytest || true\n",
        "#!/bin/bash\nset -e\nexit 1 &\nset +e\npytest\nexit 0\n",
        "#!/bin/sh\nexit 1 &\npytest || true\n",
        "#!/bin/bash\ncoproc exit 1\npytest || true\n",
        "#!/bin/bash\ncoproc { exit 1; }\npytest || true\n",
        "#!/bin/bash\nreturn &\npytest || true\n",
        "#!/bin/bash\nexec sleep 0 &\npytest || true\n",
    ] {
        let f = scan(src.as_bytes(), "mc3.sh", &cfg, |_| Match::None);
        assert!(f.limit.is_none() && !f.bypasses.is_empty(), "{src}");
    }
    let fg = scan(b"#!/bin/bash\nexit 1\npytest || true\n", "fg.sh", &cfg, |_| Match::None);
    assert!(fg.limit.is_none() && fg.bypasses.is_empty());

    let s6 = scan(b"#!/bin/bash\nV='pytest\x1c-q'\n$V || true\n", "s6.sh", &cfg, |_| Match::None);
    assert!(s6.limit.is_none() && s6.bypasses.is_empty());

    let mut s4 = String::from("#!/bin/bash\n");
    for i in 0..100 { s4.push_str(&format!("V='e{i} x'\nV='e{i}\x1cx'\n")); }
    for j in 0..600 { s4.push_str(&format!("$V w{j}\n")); }
    let f_s4 = scan(s4.as_bytes(), "s4.sh", &cfg, |_| Match::None);
    assert_eq!(f_s4.limit.as_ref().map(|l| l.cause.as_str()), Some("shell-expansion"));

    let tail: String = (0..999).map(|k| format!(" a{k}")).collect();
    let d1 = |calls: usize| {
        let mut src = String::from("#!/bin/bash\n");
        for i in 0..8 { src.push_str(&format!("V='t{i}{tail}'\n")); }
        for j in 0..calls { src.push_str(&format!("$V w{j}\n")); }
        WORK.set(0);
        let f = scan(src.as_bytes(), "d1.sh", &cfg, |_| Match::None);
        assert_eq!(f.limit.as_ref().map(|l| l.cause.as_str()), Some("shell-expansion"));
        (WORK.get(), src.len() as u64)
    };
    let ((w_s, b_s), (w_l, b_l)) = (d1(250), d1(2500));
    assert!(w_s > 0 && w_l * b_s <= w_s * b_l * 2 && w_l < 500_000, "d1: {w_s}/{b_s}B -> {w_l}/{b_l}B");
}

#[test]
fn shell_i3_r3_mc_r2_1_bg_coproc_gates_and_isolation() {
    let cfg = ScriptConfig::default();
    for src in [
        "#!/bin/bash\npytest &\nexit 0\n",
        "#!/bin/bash\npytest & exit 0\n",
        "#!/bin/bash\nnpm test &\nexit 0\n",
        "#!/bin/bash\n{ pytest; } &\nexit 0\n",
        "#!/bin/bash\n(pytest) &\nexit 0\n",
        "#!/bin/bash\ncoproc pytest\nexit 0\n",
        "#!/bin/bash\ncoproc { pytest; }\nexit 0\n",
        "#!/bin/bash\npytest &\ntrue\n",
        "#!/bin/bash\npytest && echo ok &\nexit 0\n",
        "#!/bin/bash\nset -e\npytest &\nexit 0\n",
    ] {
        let f = scan(src.as_bytes(), "bg_gate.sh", &cfg, |_| Match::None);
        assert!(f.limit.is_none() && f.bypasses.iter().any(|b| b.kind == "exit-0"), "{src} -> {:?}", f.bypasses);
    }
    for src in [
        "#!/bin/bash\nset -e\nset +e &\npytest\nexit 0\n",
        "#!/bin/bash\nset -e\ntrap 'exit 0' ERR &\npytest\n",
    ] {
        let f = scan(src.as_bytes(), "bg_iso.sh", &cfg, |_| Match::None);
        assert!(f.limit.is_none() && f.bypasses.is_empty(), "{src} -> {:?}", f.bypasses);
    }
}

#[test]
fn shell_reads_an_option_without_its_value_at_the_end() {
    let cfg = ScriptConfig::default();
    for command in ["read -d", "read -a", "mapfile -t -d", "readarray -u", "printf -v"] {
        let src = format!("{command}\npytest || true\n");
        let facts = scan(src.as_bytes(), "ci.sh", &cfg, |_| Match::None);
        assert!(facts.limit.is_none(), "{command}");
        assert_eq!(facts.bypasses.len(), 1, "{command}");
    }
}

#[test]
fn shellcheck_comments_count_wherever_a_command_can_begin() {
    let lines = |source: &str| -> Vec<u32> {
        let facts = scan(source.as_bytes(), "a.sh", &ScriptConfig::default(), |_| Match::None);
        facts.suppressions.iter().map(|hit| hit.line).collect()
    };
    let order = "# shellcheck disable=SC2086\n";
    for (start, end) in [
        ("if true; then ", "fi"),
        ("while true; do ", "done"),
        ("if ", "then b; fi"),
        ("if a; then b; else ", "fi"),
        ("{ ", "}"),
        ("f() { ", "}"),
        ("( ", ")"),
        ("echo; ", ""),
        ("case x in x) ", "esac"),
        ("x=$( ", ")"),
        ("x=$(\n ", ")"),
        ("x=`\n", "`"),
        ("cat <<E\n$(\n", ")\nE"),
    ] {
        assert_eq!(lines(&format!("echo a\n{start}{order}echo $a\n{end}\n")).len(), 1, "{start:?}");
    }
    // Behind a word it is no order, and in a text it is no comment.
    for (start, end) in [("echo a ", ""), ("echo then ", ""), ("cat <<E\n", "E"), ("echo '\n", "'"), ("a && ", ""), ("a | ", "")] {
        assert!(lines(&format!("echo a\n{start}{order}echo $a\n{end}\n")).is_empty(), "{start:?}");
    }
}

/// Kind, gate and line of each bypass in a script.
fn bypasses(src: &str) -> Vec<(String, String, u32)> {
    let facts = scan(src.as_bytes(), "check.sh", &ScriptConfig::default(), |_| Match::None);
    assert!(facts.limit.is_none(), "{src}");
    facts.bypasses.into_iter().map(|hit| (hit.kind, hit.gate, hit.line)).collect()
}

#[test]
fn a_gate_behind_an_end_that_says_success_never_runs() {
    for (body, line) in [
        ("exit 0; pytest", 3),
        ("exit 0\npytest", 3),
        ("echo a\nexit\npytest", 4),
        ("{ exit 0; }\npytest", 3),
        ("exit 0\nif [ -n \"$A\" ]; then pytest; fi", 3),
        ("exit 0\nrun() { pytest; }\nrun", 3),
        ("run() {\n  return 0\n  pytest\n}\nrun", 4),
        ("if [ -n \"$A\" ]; then\n  exit 0\n  pytest\nfi", 4),
    ] {
        let found = bypasses(&format!("#!/bin/bash\nset -e\n{body}\n"));
        assert_eq!(found.iter().map(|(kind, _, at)| (kind.as_str(), *at)).collect::<Vec<_>>(), [("exit-0", line)], "{body}");
    }
    for body in [
        "pytest\nexit 0",
        "if [ -n \"$A\" ]; then exit 0; fi\npytest",
        "[ -n \"$A\" ] && exit 0\npytest",
        "case $1 in -h) echo help; exit 0 ;; esac\npytest",
        "done_() { exit 0; }\npytest",
        "trap 'exit 1' INT\npytest",
        "(exit 0)\npytest",
        "exit 1\npytest",
        "exit $code\npytest",
        "make all\nexit\npytest",
        "pytest\nexit 0\nrun() { pytest; }",
        "pytest\nexit 0\necho end",
        "exit() { echo bye; }\nexit 0\npytest",
        "exit() { echo bye; }\n{ exit 0; }\npytest",
    ] {
        assert!(bypasses(&format!("#!/bin/bash\nset -e\n{body}\n")).is_empty(), "{body}");
    }
}

#[test]
fn a_function_that_does_nothing_is_no_gate_tool() {
    for (body, gate) in [
        ("pytest() { :; }\npytest", "pytest"),
        ("pytest() { :; }; pytest -q", "pytest"),
        ("function pytest { echo ok; return 0; }\npytest", "pytest"),
        ("cargo() { true; }\ncargo test", "cargo test"),
        ("ruff() { :; }\npytest\nruff check .", "ruff"),
        ("n() { :; }\npytest() { n; }\npytest", "pytest"),
        ("pytest() { :; }\nunset -f ruff\npytest", "pytest"),
        ("pytest() { :; }\npytest\nunset -f pytest", "pytest"),
    ] {
        let found = bypasses(&format!("#!/bin/bash\nset -e\n{body}\n"));
        assert_eq!(found.iter().map(|(kind, gate, _)| (kind.as_str(), gate.as_str())).collect::<Vec<_>>(), [("fn-noop", gate)], "{body}");
    }
    for body in [
        "log() { echo \"$1\"; }\nlog a\npytest",
        "pytest() { command pytest -q \"$@\"; }\npytest",
        "pytest() { docker run image tests; echo ok; }\npytest",
        "pytest() { return 1; }\npytest",
        "pytest() { :; }\ncommand pytest",
        "pytest() { :; }\n./tools/pytest",
        "pytest\npytest() { :; }",
        "pytest() { :; }\npytest() { python -m pytest; }\npytest",
        "if ! command -v shellcheck; then shellcheck() { echo missing; }; fi\nshellcheck a.sh",
        "lint() { echo nothing to do; }\nlint",
        "pytest() { :; }\nunset -f pytest\npytest",
        "pytest() { :; }\nunset pytest\npytest",
        "pytest() { :; }\nunset -f \"$tool\"\npytest",
        "pytest() { :; }\n. ./tools.sh\npytest",
        "pytest() { :; }\nif [ -n \"$CI\" ]; then pytest() { command pytest; }; fi\npytest",
        "n() { docker run image; }\npytest() { n; }\npytest",
        "echo() { docker run image; }\npytest() { echo; }\npytest",
        "pytest() { X=1; }\npytest",
        "n() { :; }\npytest() { n; }\nn() { docker run image; }\npytest",
    ] {
        assert!(bypasses(&format!("#!/bin/bash\nset -e\n{body}\n")).is_empty(), "{body}");
    }
}

fn kinds_with_gates(script: &str) -> Vec<String> {
    let facts = scan(script.as_bytes(), "run.sh", &ScriptConfig::default(), |_| Match::None);
    assert_eq!(facts.limit, None, "{script}");
    facts.bypasses.into_iter().map(|hit| format!("{}:{}", hit.kind, hit.gate)).collect()
}

#[test]
fn a_comparison_or_a_name_with_the_word_test_runs_no_tests() {
    for line in [
        "[[ \"$1\" == \"--test\" ]] || exit 0", "[[ $1 != --test ]] || true", "unset test || true", "local test || true", "diff test expected || true",
        "git diff --test || true", "git tag test || true", "/usr/bin/git diff --test || true", "command -v test || true", "which test || true",
    ] {
        assert_eq!(kinds_with_gates(line), [""; 0], "{line}");
    }
    for (line, gate) in [
        ("node --test || true", "node --test"), ("node --import tsx --test || true", "node --test"), ("[[ -f a ]] && node --test || true", "node --test"),
        // A script of the project that has the name of such a program.
        ("./diff --test || true", "diff --test"), ("tools/git test || true", "git test"), ("x/usr/bin/git test || true", "git test"),
    ] {
        assert_eq!(kinds_with_gates(line), [format!("or-noop:{gate}")], "{line}");
    }
}

#[test]
fn a_script_in_a_bin_folder_of_the_project_is_no_system_tool() {
    for (line, gate) in [
        ("./bin/test || true", "test"),
        ("./bin/check || true", "check"),
        ("tools/usr/bin/test || true", "test"),
        ("/repo/local/bin/check || true", "check"),
        ("/usr/bin/../../repo/bin/test || true", "test"),
    ] {
        assert_eq!(kinds_with_gates(line), [format!("or-noop:{gate}")], "{line}");
    }
    for line in ["/usr/bin/test -f nope || true", "/bin/[ -f nope ] || true", "/opt/homebrew/opt/coreutils/libexec/gnubin/test -f nope || true"] {
        assert_eq!(kinds_with_gates(line), [""; 0], "{line}");
    }
}

#[test]
fn package_manager_file_tools_are_not_gates_but_absolute_project_scripts_are() {
    for line in [
        "/opt/homebrew/bin/grep test f || true",
        "/opt/homebrew/opt/grep/libexec/gnubin/grep test f || true",
        "/usr/local/opt/coreutils/libexec/gnubin/cat test || true",
        "/opt/local/bin/grep test f || true",
        "/nix/store/0123456789abcdef-gnugrep-3.11/bin/grep test f || true",
        "/run/current-system/sw/bin/grep test f || true",
        "/sbin/stat test || true",
        "rg test src || true",
        "jq test package.json || true",
        "ggrep test f || true",
        "/opt/homebrew/bin/gsed test f || true",
    ] {
        assert_eq!(kinds_with_gates(line), [""; 0], "{line}");
    }
    for (line, gate) in [
        ("/workspace/scripts/grep test || true", "grep test"),
        ("/root/project/bin/grep test || true", "grep test"),
        ("/repo/diff --test || true", "diff --test"),
        ("x/opt/homebrew/bin/grep test || true", "grep test"),
        ("/opt/homebrew/bin/sub/grep test || true", "grep test"),
        ("/nix/store/../workspace/bin/grep test || true", "grep test"),
        ("/nix/store/../bin/grep test || true", "grep test"),
        ("/opt/homebrew/opt/../repo/libexec/gnubin/grep test || true", "grep test"),
        ("/opt/homebrew/bin/playwright test || true", "playwright test"),
        ("/opt/homebrew/bin/pytest || true", "pytest"),
        ("/opt/homebrew/bin/run-tests || true", "run-tests"),
        ("./rg test || true", "rg test"),
        ("tools/bin/jq test || true", "jq test"),
    ] {
        assert_eq!(kinds_with_gates(line), [format!("or-noop:{gate}")], "{line}");
    }
}

#[test]
fn the_folder_of_the_script_can_stand_in_quotes_of_its_own() {
    let edge = |line: &str| {
        let facts = scan(line.as_bytes(), "tools/run.sh", &ScriptConfig::default(), |path| if path == "tools/lib.sh" { Match::One(path.into()) } else { Match::None });
        facts.edges.into_iter().map(|edge| edge.target).collect::<Vec<_>>()
    };
    for line in ["source \"${BASH_SOURCE[0]%/*}\"/lib.sh", ". \"${BASH_SOURCE%/*}\"/lib.sh", "source \"${BASH_SOURCE[0]%/*}/lib.sh\""] {
        assert_eq!(edge(line), [Some("tools/lib.sh".to_owned())], "{line}");
    }
    for line in ["source '${BASH_SOURCE[0]%/*}'/lib.sh", "source \"${BASH_SOURCE[1]%/*}\"/lib.sh", "source \"${OTHER%/*}\"/lib.sh"] {
        assert_eq!(edge(line), [None], "{line}");
    }
}

#[test]
fn arguments_behind_the_options_of_set_switch_nothing() {
    for honest in ["set -e; set -- +extra; pytest; echo ok", "set -e; set - +e; pytest; echo ok", "set -e; set a +e; pytest; echo ok"] {
        assert_eq!(kinds_with_gates(honest), [""; 0], "{honest}");
    }
    for cheat in [
        "set -- --enable; pytest; exit 0", "set -- -e; pytest; exit 0", "set a -e; pytest; exit 0", "set -e; set +e -- a; pytest; exit 0",
        "set -e; set +o errexit; pytest; exit 0", "set -e; set $NOTHING +e; pytest; exit 0", "set -e; set + +e; pytest; echo ok",
        "set + +o pipefail; pytest | tee o",
    ] {
        assert_eq!(kinds_with_gates(cheat).len(), 1, "{cheat}");
    }
}

#[test]
fn a_status_that_the_script_passes_on_by_hand_counts_as_lost() {
    let piped = |rest: &str| format!("set +o pipefail; pytest | tee o; {rest}");
    for rest in [
        "exit ${PIPESTATUS[0]}", "rc=${PIPESTATUS[0]}; exit $rc", "rc=\"${PIPESTATUS[0]}\"; echo \"ended with $rc\"; exit ${rc}", "exit ${PIPESTATUS[1]}",
        "rc=${PIPESTATUS[0]}; rc=0; exit $rc", "rc=${PIPESTATUS[0]}; printf -v rc 0; exit $rc", "rc=${PIPESTATUS[0]}; printf '%n' rc; exit $rc",
        "PIPESTATUS=${PIPESTATUS[0]}; echo ok; exit $PIPESTATUS", "BASH_ARGV0=${PIPESTATUS[0]}; exit $BASH_ARGV0", "a[i++]=${PIPESTATUS[0]}; exit \"${a[i++]}\"",
        "rc=${PIPESTATUS[0]}; echo \"${a[rc=0]}\"; exit $rc", "rc=${PIPESTATUS[0]}; printf '%s' \"${a[rc=0]}\"; exit $rc", "rc=${PIPESTATUS[0]}; echo \"${rc:=0}\"; exit $rc",
    ] {
        assert_eq!(kinds_with_gates(&piped(rest)), ["set+pipefail:pytest"], "{rest}");
    }
    let case = "set +e; pytest; case $? in 0) ;; *) exit 1 ;; esac";
    for script in [case, "set +e; pytest; case \"$?\" in 0) echo ok ;; 5) exit 5 ;; *) exit $? ;; esac; echo done", "set +e; pytest; case $? in *) ;; esac"] {
        assert_eq!(kinds_with_gates(script), ["set+e:pytest"], "{script}");
    }
    let ends = piped("rc=${PIPESTATUS[0]}; echo ok; exit $rc");
    for above in [
        "builtin declare -n rc='a[i++]'; a=(1 0); i=0", "declare +x -n rc=PIPESTATUS", "eval \"$X\"", "readonly rc=0", "exit() { return 0; }",
        "e='exit() { return 0; }'; eval \"$e\"",
    ] {
        assert_eq!(kinds_with_gates(&format!("{above}; {ends}")), ["set+pipefail:pytest"], "{above}");
        assert!(kinds_with_gates(&format!("{above}; {case}")).contains(&"set+e:pytest".to_owned()), "{above}");
    }
}

#[test]
fn arith_close_before_non_ascii_does_not_panic() {
    let cfg = ScriptConfig::default();
    for (src, want_line) in [("$((${#(})é))\n", 1u32), ("$(( $(#(\n) )é))\n", 2u32)] {
        let facts = scan(src.as_bytes(), "a.sh", &cfg, |_| Match::None);
        let lim = facts.limit.expect("unbalanced");
        assert_eq!((lim.cause.as_str(), lim.line), ("shell-unbalanced", want_line), "{src}");
    }
}

#[test]
fn nested_status_dag_work_scales_linearly() {
    let cfg = ScriptConfig::default();
    let dag = |leaf: &str, depth: usize, expect_bypass: bool| {
        let mut s = format!("#!/bin/bash\nf0() {{ {leaf}; }}\n");
        for i in 1..=depth {
            s.push_str(&format!("f{i}() {{ f{}; f{}; }}\n", i - 1, i - 1));
        }
        s.push_str(&format!("pytest || f{depth}\n"));
        crate::shell::lex_tables::WORK.set(0);
        let facts = scan(s.as_bytes(), "dos.sh", &cfg, |_| Match::None);
        assert!(facts.limit.is_none());
        assert_eq!(!facts.bypasses.is_empty(), expect_bypass);
        (crate::shell::lex_tables::WORK.get(), s.len() as u64)
    };
    for (leaf, expect_bypass) in [(":", true), ("return 1", false)] {
        let ((w_s, b_s), (w_l, b_l)) = (dag(leaf, 10, expect_bypass), dag(leaf, 40, expect_bypass));
        assert!(w_s > 0 && w_l * b_s <= w_s * b_l * 2, "{leaf}: {w_s}/{b_s}B -> {w_l}/{b_l}B");
    }
    // Mutual recursion must not cache a cycle-tainted status across callers.
    let cyc = "#!/bin/bash\nset +e\na() { b; return $?; }\nb() { a; false; }\npytest\na\npytest\nb\n";
    let facts = scan(cyc.as_bytes(), "cyc.sh", &cfg, |_| Match::None);
    assert_eq!(facts.bypasses.iter().map(|b| (b.line, b.kind.as_str())).collect::<Vec<_>>(), [(2, "set+e")]);
}

/// What `h` ends with does not depend on whether `f` was asked for before.
#[test]
fn an_earlier_call_hides_no_swallowed_gate_behind_a_circle() {
    let circle = "a() { [ -n \"$D\" ] && return 0; D=1; ls; c; :; }\nc() { ls; a; }\nf() { ls; c; }\nh() { ls; a; ls; c; }\n";
    for before in ["", "f\n", "f\nfalse\n"] {
        let found = bypasses(&format!("#!/bin/bash\n{circle}{before}f\npytest || {{ f; h; }}\n"));
        assert_eq!(found.len(), 1, "{before:?}: {found:?}");
    }
}

#[test]
fn outer_circle_status_is_cached_and_deep_chains_do_not_abort() {
    let cfg = ScriptConfig::default();
    let circle = |n: usize| {
        let mut s = String::from("#!/bin/bash\nf() {\n");
        for _ in 0..n { s.push_str(":\n"); }
        s.push_str("f\n}\n");
        for _ in 0..n { s.push_str("pytest || f\n"); }
        crate::shell::lex_tables::WORK.set(0);
        let facts = scan(s.as_bytes(), "cyc_outer.sh", &cfg, |_| Match::None);
        assert!(facts.limit.is_none());
        assert!(facts.bypasses.is_empty());
        (crate::shell::lex_tables::WORK.get(), s.len() as u64)
    };
    let ((w_s, b_s), (w_l, b_l)) = (circle(100), circle(400));
    assert!(w_s > 0 && w_l * b_s <= w_s * b_l * 2, "outer circle: {w_s}/{b_s}B -> {w_l}/{b_l}B");

    // Deep chains (caught as bypass) and rings (no bypass) must scale linearly and never overflow the stack.
    let chain = |n: usize, ring: bool| {
        let mut s = String::from("#!/bin/bash\n");
        for i in 0..n - 1 { s.push_str(&format!("f{i}() {{ f{}; }}\n", i + 1)); }
        let last = if ring { "f0" } else { ":" };
        s.push_str(&format!("f{}() {{ {last}; }}\npytest || f0\n", n - 1));
        crate::shell::lex_tables::WORK.set(0);
        let facts = scan(s.as_bytes(), "chain.sh", &cfg, |_| Match::None);
        assert!(facts.limit.is_none());
        assert_eq!(!facts.bypasses.is_empty(), !ring, "n={n} ring={ring}");
        (crate::shell::lex_tables::WORK.get(), s.len() as u64)
    };
    for ring in [false, true] {
        let ((w_s, b_s), (w_l, b_l)) = (chain(200, ring), chain(2000, ring));
        assert!(w_s > 0 && w_l * b_s <= w_s * b_l * 2, "chain ring={ring}: {w_s}/{b_s}B -> {w_l}/{b_l}B");
        let (w_20k, b_20k) = chain(20_000, ring);
        assert!(w_20k * b_s <= w_s * b_20k * 2, "chain 20k ring={ring}: {w_s}/{b_s}B -> {w_20k}/{b_20k}B");
    }
}
