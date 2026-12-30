use std::collections::{BTreeSet, HashMap, HashSet};
use crate::pwsh::lex_match::WORK;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::authority::script::{EdgeStatus, Match, ScriptConfig, ScriptFacts};
use crate::pwsh::{decode_pwsh, edges, lex, scan};

#[derive(Deserialize)]
struct CasesFile {
    gate_cases: Vec<GateCase>,
    suppressions: Vec<SuppCase>,
    limits: Vec<LimitCase>,
    edges: Vec<EdgeCase>,
}

#[derive(Deserialize)]
struct GateCase {
    name: String,
    body: String,
    prefix_eap_stop: bool,
    want: Vec<String>,
    known_fn: bool,
}

#[derive(Deserialize)]
struct SuppCase {
    name: String,
    src: String,
    want: Vec<(u32, String, String, String)>,
}

#[derive(Deserialize)]
struct LimitCase {
    name: String,
    src: String,
    cause: String,
}

#[derive(Deserialize)]
struct EdgeCase {
    name: String,
    path: String,
    src: String,
    files: Vec<String>,
    roots: Vec<String>,
    want: Vec<(u32, String, String, Option<String>, String)>,
}

#[derive(Deserialize)]
struct ExtentsFile {
    cases: Vec<ExtentCase>,
}

#[derive(Deserialize)]
struct ExtentCase {
    name: String,
    src: String,
    extents: Vec<(usize, usize)>,
}

fn load_cases() -> CasesFile {
    serde_json::from_str(include_str!("pwsh_cases.json")).expect("valid pwsh_cases.json")
}

fn load_extents() -> ExtentsFile {
    serde_json::from_str(include_str!("pwsh_extents.json")).expect("valid pwsh_extents.json")
}

fn make_lookup(files: &[String]) -> impl FnMut(&str) -> Match + '_ {
    let exact: HashSet<&str> = files.iter().map(String::as_str).collect();
    let mut by_lower: HashMap<String, Vec<&str>> = HashMap::new();
    for item in files {
        by_lower.entry(item.to_lowercase()).or_default().push(item.as_str());
    }
    move |cand: &str| {
        if exact.contains(cand) {
            return Match::One(cand.to_owned());
        }
        match by_lower.get(&cand.to_lowercase()).map(Vec::as_slice) {
            Some([only]) => Match::One((*only).to_owned()),
            Some(many) if many.len() > 1 => Match::Many,
            _ => Match::None,
        }
    }
}

fn edge_status_str(status: EdgeStatus) -> &'static str {
    match status {
        EdgeStatus::Resolved => "resolved",
        EdgeStatus::External => "external",
        EdgeStatus::Unresolved => "unresolved",
    }
}

#[test]
fn pwsh_gate_cases_and_known_false_negatives() {
    let data = load_cases();
    assert!(data.gate_cases.len() >= 132);
    let cfg = ScriptConfig::default();
    let mut fn_names = HashSet::new();
    for case in &data.gate_cases {
        if case.known_fn {
            fn_names.insert(case.name.as_str());
        }
        let full = if case.prefix_eap_stop {
            format!("$ErrorActionPreference='Stop'\n{}\n", case.body)
        } else {
            format!("{}\n", case.body)
        };
        let facts = scan(full.as_bytes(), "gate.ps1", &cfg, |_| Match::None);
        assert!(facts.limit.is_none(), "case {} hit limit {:?}", case.name, facts.limit);
        let got: Vec<String> = facts
            .bypasses
            .iter()
            .map(|h| h.kind.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut want = case.want.clone();
        want.sort();
        assert_eq!(got, want, "mismatch on gate case {}", case.name);
        for hit in &facts.bypasses {
            assert_eq!(hit.rule, "goodfence-gate-bypass-added");
            assert!(!hit.statement.is_empty(), "empty statement on {}", case.name);
        }
    }
    for req in [
        "FN & (gcm)",
        "FN bare native, no tail",
        "FN later native resets",
        "FN || then $?",
        "FN Invoke-Expression",
        "FN splat",
        "FN PSDefault",
    ] {
        assert!(fn_names.contains(req), "missing documented FN {req}");
    }
}

#[test]
fn pwsh_extents_match_oracle() {
    let data = load_extents();
    for case in &data.cases {
        let text = decode_pwsh(case.src.as_bytes()).expect("valid utf-8");
        let res = lex::lex_pwsh(&text).expect("lex ok");
        assert_eq!(res.extents, case.extents, "extent mismatch on {}", case.name);
    }
}

#[test]
fn pwsh_parse_limits() {
    let data = load_cases();
    let cfg = ScriptConfig::default();
    for case in &data.limits {
        let facts = scan(case.src.as_bytes(), "limit.ps1", &cfg, |_| Match::None);
        let lim = facts.limit.as_ref().unwrap_or_else(|| panic!("expected limit on {}", case.name));
        assert_eq!(lim.cause, case.cause, "wrong cause on {}", case.name);
        assert_eq!(lim.rule, "goodfence-parse-limit");
        assert!(lim.line >= 1);
        assert!(facts.bypasses.is_empty());
        assert!(facts.functions.is_empty());
        assert!(facts.suppressions.is_empty());
        assert!(facts.edges.is_empty());
    }
}

#[test]
fn pwsh_suppressions() {
    let data = load_cases();
    let cfg = ScriptConfig::default();
    for case in &data.suppressions {
        let facts = scan(case.src.as_bytes(), "supp.ps1", &cfg, |_| Match::None);
        assert!(facts.limit.is_none(), "unexpected limit on {}", case.name);
        let got: Vec<(u32, String, String, String)> = facts
            .suppressions
            .iter()
            .map(|s| (s.line, s.kind.clone(), s.lint.clone(), s.target.clone()))
            .collect();
        assert_eq!(got, case.want, "suppression mismatch on {}", case.name);
    }
}

#[test]
fn pwsh_edge_resolution() {
    let data = load_cases();
    for case in &data.edges {
        let cfg = ScriptConfig {
            source_roots: case.roots.clone(),
            ..ScriptConfig::default()
        };
        let lookup = make_lookup(&case.files);
        let facts = scan(case.src.as_bytes(), &case.path, &cfg, lookup);
        assert!(facts.limit.is_none(), "unexpected limit on {}", case.name);
        let got: Vec<(u32, String, String, Option<String>, String)> = facts
            .edges
            .iter()
            .map(|e| {
                (
                    e.line,
                    e.kind.clone(),
                    e.raw.clone(),
                    e.target.clone(),
                    edge_status_str(e.status).to_owned(),
                )
            })
            .collect();
        assert_eq!(got, case.want, "edge mismatch on {}", case.name);
    }
}

#[test]
fn pwsh_encoding_bom_crlf_and_invalid() {
    let cfg = ScriptConfig::default();
    let body = "$x = 'é'\r\nInvoke-Pester -EA Ignore\r\n";
    let mut utf8_bom = vec![0xef, 0xbb, 0xbf];
    utf8_bom.extend_from_slice(body.as_bytes());
    let mut utf16_le = vec![0xff, 0xfe];
    let mut utf16_be = vec![0xfe, 0xff];
    for u in body.encode_utf16() {
        utf16_le.extend_from_slice(&u.to_le_bytes());
        utf16_be.extend_from_slice(&u.to_be_bytes());
    }
    for buf in [utf8_bom, utf16_le, utf16_be] {
        let manifest = scan(&buf, "bom.PSD1", &cfg, |_| Match::None);
        assert!(manifest.limit.is_none() && manifest.bypasses.is_empty());
        assert_eq!(manifest.line_count, 2);
        let facts = scan(&buf, "bom.ps1", &cfg, |_| Match::None);
        assert_eq!(manifest.token_count, facts.token_count);
        assert!(facts.limit.is_none());
        assert_eq!(facts.line_count, 2);
        assert_eq!(facts.bypasses.len(), 1);
        assert_eq!(facts.bypasses[0].line, 2);
        assert_eq!(facts.bypasses[0].kind, "ea-silent");
        assert_eq!(facts.bypasses[0].gate, "invoke-pester");
    }
    let bad_samples: &[&[u8]] = &[
        &[0xff, 0xfe, 0x41],
        &[0xfe, 0xff, 0x00],
        &[0xff, 0xfe, 0x00, 0xd8],
        b"\xff\xfe\x00\x00I\x00\x00\x00",
        b"\x00\x00\xfe\xff\x00\x00\x00I",
        &[0x80, 0x81, 0x82],
        &[0xef, 0xbb, 0xbf, 0xff, 0xfe],
    ];
    for raw in bad_samples {
        let facts = scan(raw, "bad.ps1", &cfg, |_| Match::None);
        assert_eq!(scan(raw, "bad.psd1", &cfg, |_| Match::None), facts);
        let lim = facts.limit.as_ref().expect("encoding limit");
        assert_eq!(lim.cause, "powershell-encoding");
        assert_eq!(lim.line, 1);
        assert_eq!(lim.rule, "goodfence-parse-limit");
        assert_eq!(facts.line_count, 0);
        assert_eq!(facts.token_count, 0);
    }
}

#[test]
fn pwsh_custom_gates_functions_and_clones() {
    let cfg = ScriptConfig {
        gate_commands: vec![
            "just verify".to_owned(),
            "Invoke-MyCheck".to_owned(),
            "./custom_gate.ps1".to_owned(),
        ],
        ..ScriptConfig::default()
    };
    let custom_src = concat!(
        "$ErrorActionPreference='Stop'\n",
        "just verify || $(exit 0)\n",
        "try { just verify } catch {}\n",
        "Invoke-MyCheck -ErrorAction Ignore\n",
        "./custom_gate.ps1 -EA 0\n",
    );
    let facts = scan(custom_src.as_bytes(), "custom.ps1", &cfg, |_| Match::None);
    let got: Vec<(u32, &str, &str)> = facts
        .bypasses
        .iter()
        .map(|b| (b.line, b.kind.as_str(), b.gate.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            (2, "or-noop", "just verify"),
            (4, "ea-silent", "invoke-mycheck"),
            (5, "ea-silent", "./custom_gate.ps1"),
        ]
    );

    let clone_src = concat!(
        "function Run-Check {\n",
        "  param($Name)\n",
        "  Write-Host \"hello $Name\"\n",
        "  $x = Get-Item -Path ./foo\n",
        "  if ($x) {\n",
        "    Invoke-Pester -Path $x\n",
        "  }\n",
        "}\n",
    );
    let cfacts = scan(clone_src.as_bytes(), "clones.ps1", &ScriptConfig::default(), |_| Match::None);
    assert_eq!(cfacts.functions.len(), 1);
    let f = &cfacts.functions[0];
    assert_eq!(f.name, "Run-Check");
    assert_eq!(f.line, 1);
    assert_eq!(f.end_line, 8);
    let toks: Vec<Vec<&str>> = f
        .statements
        .iter()
        .map(|s| s.tokens.iter().collect())
        .collect();
    assert_eq!(
        toks,
        vec![
            vec!["param", "(", "$"],
            vec!["$", "=", "get-item", "-path", "S"],
            vec!["if", "(", "$"],
            vec!["invoke-pester", "-path", "$"],
        ]
    );
    assert_eq!(f.body_tokens, 14);
    let expected_first_key = u64::from_be_bytes(crate::blake2s::blake2s(b"param ( $"));
    assert_eq!(f.statements[0].key, expected_first_key);

    let fn_src = concat!(
        "function Alpha {\n",
        "  pytest || $(exit 0)\n",
        "}\n",
        "function Beta {\n",
        "  Invoke-Pester -EA Ignore\n",
        "}\n",
    );
    let fn_facts = scan(fn_src.as_bytes(), "fns.ps1", &ScriptConfig::default(), |_| Match::None);
    assert!(fn_facts.limit.is_none());
    let fn_bypasses: Vec<(&str, &str, &str, &str)> = fn_facts
        .bypasses
        .iter()
        .map(|b| (b.enclosing_function.as_str(), b.kind.as_str(), b.gate.as_str(), b.statement.as_str()))
        .collect();
    assert_eq!(
        fn_bypasses,
        vec![
            ("alpha", "or-noop", "pytest", "pytest || $( exit N"),
            ("beta", "ea-silent", "invoke-pester", "invoke-pester -ea S"),
        ]
    );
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
fn pwsh_linearity_20k_vs_80k() {
    let patterns: &[(&str, &str)] = &[
        ("plain", "foo -a $b 'c' \"d\"\n"),
        ("dq-sub", "\"a $(b \"c $(d)\") e\"\n"),
        ("here", "@'\nx\n'@\n"),
        ("backtick", "a`b`c "),
        ("open[", "$a[1][2]\n"),
        ("comment", "<# # #>\n"),
        ("dollar", "$ $ $ "),
        ("lt", "< "),
        ("at", "@ "),
        ("minus", "- "),
        ("attr", "[a(b='c')]\n"),
        ("gates", "pytest\n"),
        ("gates+exit", "pytest\nexit 0\n"),
        ("try", "try { pytest } catch {}\n"),
        ("or", "pytest || Write-Host x\n"),
    ];
    let cfg = ScriptConfig::default();
    for &(name, unit) in patterns {
        let s20 = unit.repeat(20_000 / unit.len());
        let s80 = unit.repeat(80_000 / unit.len());
        let r20 = lex::lex_pwsh(&s20).expect("lex 20k");
        let r80 = lex::lex_pwsh(&s80).expect("lex 80k");
        let spb20 = r20.steps as f64 / s20.len() as f64;
        let spb80 = r80.steps as f64 / s80.len() as f64;
        eprintln!(
            "pwsh {name}: 20k={}B/{}steps ({spb20:.3}/B) -> 80k={}B/{}steps ({spb80:.3}/B) ratio={:.3}x",
            s20.len(),
            r20.steps,
            s80.len(),
            r80.steps,
            spb80 / spb20
        );
        check_linear_steps(name, s20.len(), r20.steps, s80.len(), r80.steps)
            .unwrap_or_else(|e| panic!("{e}"));

        let f20 = scan(s20.as_bytes(), "lin.ps1", &cfg, |_| Match::None);
        let f80 = scan(s80.as_bytes(), "lin.ps1", &cfg, |_| Match::None);
        assert!(f20.limit.is_none(), "unexpected limit on linearity pattern {name} (20k)");
        assert!(f80.limit.is_none(), "unexpected limit on linearity pattern {name} (80k)");
    }
}

#[test]
fn pwsh_long_chains_take_linear_work() {
    let work = |links: usize| {
        let before = crate::pwsh::util::SPLIT_WORK.get();
        scan("$a || $(exit 0) ".repeat(links).as_bytes(), "a.ps1", &ScriptConfig::default(), |_| Match::None);
        crate::pwsh::util::SPLIT_WORK.get() - before
    };
    let (one, two) = (work(200), work(400));
    assert!(one > 200 && 2 * two <= 5 * one, "{one}, then {two}");
}

#[test]
fn pwsh_linearity_check_rejects_quadratic() {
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
fn pwsh_seeded_fuzz_no_panic() {
    let alphabet = [
        "'", "\"", "\u{201c}", "\u{201d}", "\u{2018}", "\u{2019}", "#", "<#", "#>",
        "$(", "(", ")", "{", "}", "[", "]", "`", "@'", "@\"", "'@", "\"@",
        "$x", "${a:b}", "pytest", ";", "|", "||", "&&", "\n", "\r\n", " ", "--%",
    ];
    let cfg = ScriptConfig::default();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_u64 = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..250 {
        let len = (next_u64() % 48) as usize + 1;
        let mut s = String::new();
        for _ in 0..len {
            let idx = (next_u64() as usize) % alphabet.len();
            s.push_str(alphabet[idx]);
        }
        let facts = scan(s.as_bytes(), "fuzz.ps1", &cfg, |_| Match::None);
        if let Some(lim) = facts.limit {
            assert!(lim.cause.starts_with("powershell-"));
            assert_eq!(lim.rule, "goodfence-parse-limit");
            assert!(lim.line >= 1);
        }
    }
}

fn serialize_facts(facts: &ScriptFacts) -> serde_json::Value {
    let lim = match &facts.limit {
        None => serde_json::Value::Null,
        Some(l) => serde_json::json!([l.cause, l.line, l.rule]),
    };
    let fns: Vec<serde_json::Value> = facts
        .functions
        .iter()
        .map(|f| {
            let stmts: Vec<serde_json::Value> = f
                .statements
                .iter()
                .map(|s| serde_json::json!([format!("{:016x}", s.key), s.weight, s.tokens.iter().collect::<Vec<_>>()]))
                .collect();
            serde_json::json!([f.name, f.line, f.end_line, f.body_tokens, stmts])
        })
        .collect();
    let sup: Vec<serde_json::Value> = facts
        .suppressions
        .iter()
        .map(|s| serde_json::json!([s.line, s.kind, s.lint, s.target]))
        .collect();
    let byp: Vec<serde_json::Value> = facts
        .bypasses
        .iter()
        .map(|b| serde_json::json!([b.line, b.kind, b.gate, b.enclosing_function, b.statement, b.rule]))
        .collect();
    let edg: Vec<serde_json::Value> = facts
        .edges
        .iter()
        .map(|e| serde_json::json!([e.line, e.raw, e.kind, e.target, edge_status_str(e.status)]))
        .collect();
    serde_json::json!({
        "lc": facts.line_count,
        "tc": facts.token_count,
        "lim": lim,
        "fn": fns,
        "sup": sup,
        "byp": byp,
        "edg": edg,
    })
}

#[test]
fn pwsh_full_facts_canonical_parity_digest() {
    let cases = load_cases();
    let extents = load_extents();
    let cfg = ScriptConfig::default();
    let mut rows: Vec<String> = Vec::new();
    for c in &cases.gate_cases {
        let full = if c.prefix_eap_stop {
            format!("$ErrorActionPreference='Stop'\n{}\n", c.body)
        } else {
            format!("{}\n", c.body)
        };
        let f = scan(full.as_bytes(), "gate.ps1", &cfg, |_| Match::None);
        rows.push(serde_json::to_string(&serde_json::json!(["gate", c.name, serialize_facts(&f)])).expect("json"));
    }
    for c in &cases.suppressions {
        let f = scan(c.src.as_bytes(), "supp.ps1", &cfg, |_| Match::None);
        rows.push(serde_json::to_string(&serde_json::json!(["supp", c.name, serialize_facts(&f)])).expect("json"));
    }
    for c in &cases.limits {
        let f = scan(c.src.as_bytes(), "limit.ps1", &cfg, |_| Match::None);
        rows.push(serde_json::to_string(&serde_json::json!(["lim", c.name, serialize_facts(&f)])).expect("json"));
    }
    for c in &cases.edges {
        let ecfg = ScriptConfig { source_roots: c.roots.clone(), ..ScriptConfig::default() };
        let f = scan(c.src.as_bytes(), &c.path, &ecfg, make_lookup(&c.files));
        rows.push(serde_json::to_string(&serde_json::json!(["edge", c.name, serialize_facts(&f)])).expect("json"));
    }
    for c in &extents.cases {
        let f = scan(c.src.as_bytes(), "ext.ps1", &cfg, |_| Match::None);
        rows.push(serde_json::to_string(&serde_json::json!(["ext", c.name, serialize_facts(&f)])).expect("json"));
    }
    assert_eq!(rows.len(), 409);
    let payload = rows.join("\n");
    let digest: String = Sha256::digest(payload.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        digest,
        "bd0c1c836d50a7d72749e328bbc3d0d9096153f5c46987760e7bb5e27be0e044",
        "Python/Rust ScriptFacts canonical parity digest mismatch"
    );
}

#[test]
fn pwsh_bare_cr_normalization_utf8_and_utf16() {
    let cfg = ScriptConfig::default();
    let comment_attack = "# setup notes\rInvoke-Pester -EA Ignore\n";
    let mut utf16_le = vec![0xff, 0xfe];
    let mut utf16_be = vec![0xfe, 0xff];
    for u in comment_attack.encode_utf16() {
        utf16_le.extend_from_slice(&u.to_le_bytes());
        utf16_be.extend_from_slice(&u.to_be_bytes());
    }
    for buf in [comment_attack.as_bytes().to_vec(), utf16_le, utf16_be] {
        let f = scan(&buf, "cr.ps1", &cfg, |_| Match::None);
        assert!(f.limit.is_none());
        let got: Vec<(u32, &str, &str)> = f.bypasses.iter().map(|b| (b.line, b.kind.as_str(), b.gate.as_str())).collect();
        assert_eq!(got, vec![(2, "ea-silent", "invoke-pester")]);
    }
    let cr_exit = scan(b"pytest\rexit 0\r", "cr2.ps1", &cfg, |_| Match::None);
    assert!(cr_exit.limit.is_none());
    assert_eq!(cr_exit.bypasses.len(), 1);
    assert_eq!((cr_exit.bypasses[0].line, cr_exit.bypasses[0].kind.as_str()), (1, "exit-0"));
    let cr_hs = scan(b"$s = @\"\nhello\r\"@\rInvoke-Pester -EA Ignore\n\"@\n", "cr3.ps1", &cfg, |_| Match::None);
    assert_eq!(cr_hs.limit.as_ref().map(|l| l.cause.as_str()), Some("powershell-unterminated-string"));
    let clean = scan(b"# clean\rWrite-Host ok\r", "clean.ps1", &cfg, |_| Match::None);
    assert!(clean.limit.is_none() && clean.bypasses.is_empty() && clean.line_count == 2);
}

#[test]
fn pwsh_unicode_ws_and_drive_letter_bmp_parity() {
    let mut ws_bits = String::with_capacity(0x10000);
    let mut drv_bits = String::with_capacity(0x10000);
    for cp in 0u32..=0xFFFF {
        if let Some(ch) = char::from_u32(cp) {
            ws_bits.push(if lex::is_ws(ch) { '1' } else { '0' });
            let probe = format!("{ch}:x");
            drv_bits.push(if edges::is_absolute_path(&probe) { '1' } else { '0' });
        } else {
            ws_bits.push('0');
            drv_bits.push('0');
        }
    }
    assert_eq!(ws_bits.bytes().filter(|&b| b == b'1').count(), 25);
    assert_eq!(drv_bits.bytes().filter(|&b| b == b'1').count(), 53);
    for cp in 0x1Cu32..=0x1Fu32 {
        assert!(!lex::is_ws(char::from_u32(cp).unwrap()));
    }
    let ws_hex: String = Sha256::digest(ws_bits.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    let drv_hex: String = Sha256::digest(drv_bits.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(ws_hex, "503800bc7cdf7e7fd3fd2ed7dc116bafd218148eeb874431cadbfddea261a325");
    assert_eq!(drv_hex, "047f768c3fb5bfd18657903209defe3e49c904391321fa46e58345c86138dcac");
    let cfg = ScriptConfig::default();
    let hs_bad = scan(b"$x = @\"\x1c\nhello\n\"@\n", "ws.ps1", &cfg, |_| Match::None);
    assert_eq!(hs_bad.limit.as_ref().map(|l| l.cause.as_str()), Some("powershell-here-string-header"));
    for payload in [b"\x1eInvoke-Pester -EA Ignore\n".as_slice(), b"Invoke-Pester \x1f-EA Ignore\n", b"pytest\n\x1dexit 0\n"] {
        let clean = scan(payload, "ws2.ps1", &cfg, |_| Match::None);
        assert!(clean.limit.is_none() && clean.bypasses.is_empty());
    }
}

#[test]
fn pwsh_allman_function_spans_and_psd1_no_gates() {
    let cfg = ScriptConfig::default();
    let src = "function Big\n\n\n\n\n{\n1\n2\n3\n4\n5\n6\n}\nfunction WithParam\n($a)\n\n{\n  Write-Host $a\n}\n";
    let facts = scan(src.as_bytes(), "allman.ps1", &cfg, |_| Match::None);
    assert!(facts.limit.is_none());
    let spans: Vec<(&str, u32, u32)> = facts.functions.iter().map(|f| (f.name.as_str(), f.line, f.end_line)).collect();
    assert_eq!(spans, vec![("Big", 1, 13), ("WithParam", 14, 19)]);
    let manifest_src = "@{\n  RootModule = '../secret/s.psm1'\n  ScriptsToProcess = @('../secret/init.ps1')\n}\n";
    let files = vec!["secret/s.psm1".to_owned(), "secret/init.ps1".to_owned()];
    let mf = scan(manifest_src.as_bytes(), "app/m.psd1", &cfg, make_lookup(&files));
    assert!(mf.limit.is_none() && mf.bypasses.is_empty() && mf.functions.is_empty() && mf.suppressions.is_empty());
    let got: Vec<(u32, &str, Option<&str>, &str)> = mf
        .edges
        .iter()
        .map(|e| (e.line, e.kind.as_str(), e.target.as_deref(), edge_status_str(e.status)))
        .collect();
    assert_eq!(got, vec![(2, "import", Some("secret/s.psm1"), "resolved"), (3, "dot", Some("secret/init.ps1"), "resolved")]);
}

#[test]
fn pwsh_i2_28_linearity_regressions() {
    let cfg = ScriptConfig::default();
    let unclosed_s = format!("\"{}\"\n", "${".repeat(10_000));
    let unclosed_l = format!("\"{}\"\n", "${".repeat(40_000));
    let pipe_s = format!("{}\n", vec!["pytest"; 2_800].join("|"));
    let pipe_l = format!("{}\n", vec!["pytest"; 11_200].join("|"));
    let word_s = format!("echo {}\n", "a".repeat(20_000));
    let word_l = format!("echo {}\n", "a".repeat(80_000));
    let fneff_s = format!("function f {{\n{}$global:ErrorActionPreference='SilentlyContinue'\n}}\n{}Invoke-Pester\n", "$x = 1\n".repeat(2_000), "f\n".repeat(2_000));
    let fneff_l = format!("function f {{\n{}$global:ErrorActionPreference='SilentlyContinue'\n}}\n{}Invoke-Pester\n", "$x = 1\n".repeat(8_000), "f\n".repeat(8_000));
    for (name, small, large) in [
        ("unclosed-braced-var", unclosed_s.as_bytes(), unclosed_l.as_bytes()),
        ("piped-gates", pipe_s.as_bytes(), pipe_l.as_bytes()),
        ("long-bareword", word_s.as_bytes(), word_l.as_bytes()),
        ("fneff", fneff_s.as_bytes(), fneff_l.as_bytes()),
    ] {
        let count = |buf: &[u8]| -> f64 {
            WORK.set(0);
            let facts = scan(buf, "lin28.ps1", &cfg, |_| Match::None);
            assert!(facts.limit.is_none(), "unexpected limit on {name}");
            WORK.get() as f64 / buf.len() as f64
        };
        let (w_s, w_l) = (count(small), count(large));
        assert!(w_s > 0.0 && w_l < w_s * 2.5, "{name}: large ({w_l:.2} steps/B) >= 2.5x small ({w_s:.2} steps/B)");
    }
}

#[test]
fn pwsh_i3_unicode_word_char_and_case_bmp_parity() {
    let mut word_bits = String::with_capacity(0x10000);
    for cp in 0u32..=0xFFFF {
        if let Some(ch) = char::from_u32(cp) {
            word_bits.push(if super::lex_match::is_word_char(ch) { '1' } else { '0' });
        } else {
            word_bits.push('0');
        }
    }
    assert_eq!(word_bits.bytes().filter(|&b| b == b'1').count(), 49344);
    let word_hex: String = Sha256::digest(word_bits.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        word_hex,
        "2bb8566b666da32dbeb8baf3a7d4005de88d24b7583e7ef6b1042421e61dd83b"
    );
    for cp in [0x093Eu32, 0x0345, 0x24B6, 0xA7CE] {
        assert!(!super::lex_match::is_word_char(char::from_u32(cp).unwrap()));
    }
    let cfg = ScriptConfig::default();
    let sym = scan(
        "function f\u{a7ce} { pytest }\nf\u{a7ce}\nexit 0\n".as_bytes(),
        "u.ps1",
        &cfg,
        |_| Match::None,
    );
    assert!(sym.limit.is_none());
    let got: Vec<(u32, &str, &str)> = sym
        .bypasses
        .iter()
        .map(|b| (b.line, b.kind.as_str(), b.gate.as_str()))
        .collect();
    assert_eq!(got, vec![(2, "exit-0", "f\u{a7ce}")]);
}

#[test]
fn pwsh_i3_callgraph_mesh11_and_chain5000() {
    let cfg = ScriptConfig::default();
    let mesh = |n: usize| {
        let calls = (0..n).map(|j| format!("f{j}")).collect::<Vec<_>>().join("; ");
        let mut src = String::new();
        for i in 0..n {
            src.push_str(&format!("function f{i} {{ {calls} }}\n"));
        }
        src.push_str("f0\n");
        WORK.set(0);
        let fm = scan(src.as_bytes(), "mesh.ps1", &cfg, |_| Match::None);
        assert!(fm.limit.is_none() && fm.bypasses.is_empty());
        WORK.get() as f64 / src.len() as f64
    };
    let (w6, w11) = (mesh(6), mesh(11));
    assert!(w6 > 0.0 && w11 < w6 * 2.5, "mesh11 ({w11:.2} steps/B) >= 2.5x mesh6 ({w6:.2} steps/B)");

    let mut chain5000 = String::new();
    for i in 0..4999 {
        chain5000.push_str(&format!("function f{i} {{ f{} }}\n", i + 1));
    }
    chain5000.push_str("function f4999 { pytest }\nf0\nexit 0\n");
    let fc = scan(chain5000.as_bytes(), "chain5000.ps1", &cfg, |_| Match::None);
    assert!(fc.limit.is_none());
    let got: Vec<(u32, &str, &str)> = fc
        .bypasses
        .iter()
        .map(|b| (b.line, b.kind.as_str(), b.gate.as_str()))
        .collect();
    assert_eq!(got, vec![(5001, "exit-0", "f0")]);
}

#[test]
fn pwsh_i3_r2_mc2_param_default_pend_threading() {
    let cfg = ScriptConfig::default();
    type Hit = (u32, &'static str, &'static str);
    let cases: &[(&str, &[Hit])] = &[
        ("param($x = (pytest))\nexit 0\n", &[(1, "exit-0", "pytest")]),
        ("param($x = $(pytest))\nexit 0\n", &[(1, "exit-0", "pytest")]),
        ("[CmdletBinding()]\nparam([string]$x = (pytest))\nexit 0\n", &[(2, "exit-0", "pytest")]),
        ("param($x = (pytest))\n$global:LASTEXITCODE = 0\nexit $LASTEXITCODE\n", &[(1, "status-reset", "pytest")]),
        ("param($x = (pytest))\nif ($LASTEXITCODE -ne 0) { exit 1 }\nexit 0\n", &[]),
    ];
    for (src, expected) in cases {
        let f = scan(src.as_bytes(), "mc2.ps1", &cfg, |_| Match::None);
        assert!(f.limit.is_none(), "{src}");
        let got: Vec<(u32, &str, &str)> = f.bypasses.iter().map(|b| (b.line, b.kind.as_str(), b.gate.as_str())).collect();
        assert_eq!(got.as_slice(), *expected, "{src}");
    }
}
