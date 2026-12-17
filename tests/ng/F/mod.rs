#![forbid(unsafe_code)]

//! Wave 2 Lane F Rust unit tests + JSONL differential parity bridge (`T1b`, `QA-M1-3`, `1/2/16/17` clone boundaries).

use crate::cfamily::extract_cfamily;
use crate::cfamily::lang_rules::{blake2s_8, hex_encode, write_cjson_str};
use crate::facts_types::{FileRole, LangDialect, PaddedSource};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};

#[derive(Deserialize)]
struct BatchReq {
    raw_path: String,
    dialect: LangDialect,
    role: FileRole,
    bytes_hex: String,
}

#[derive(Serialize)]
struct BatchResp {
    raw_path: String,
    ok: bool,
    error: Option<String>,
    facts: Option<crate::facts_types::FileFacts>,
}

fn decode_hex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (b[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

/// Invoked by `tests/ng/F/test_cfamily_parity.py` via `GF_CFAMILY_BATCH_IN` / `GF_CFAMILY_BATCH_OUT`.
/// No-op during normal `cargo test`.
#[test]
fn cfamily_parity_bridge() {
    let Ok(in_path) = std::env::var("GF_CFAMILY_BATCH_IN") else {
        return;
    };
    let out_path = std::env::var("GF_CFAMILY_BATCH_OUT").expect("GF_CFAMILY_BATCH_OUT required");
    let reader = BufReader::new(fs::File::open(&in_path).expect("open batch in"));
    let mut writer = BufWriter::new(fs::File::create(&out_path).expect("create batch out"));
    let mut scratch: Vec<u8> = Vec::new();
    for line in reader.lines() {
        let line = line.expect("read line");
        if line.trim().is_empty() {
            continue;
        }
        let req: BatchReq = serde_json::from_str(&line).expect("parse req");
        scratch.clear();
        scratch.extend_from_slice(&decode_hex(&req.bytes_hex));
        let padded = PaddedSource::from_vec(&req.raw_path, req.dialect, req.role, &mut scratch);
        let resp = match extract_cfamily(&padded) {
            Ok(facts) => BatchResp { raw_path: req.raw_path, ok: true, error: None, facts: Some(facts) },
            Err(e) => BatchResp { raw_path: req.raw_path, ok: false, error: Some(e.to_string()), facts: None },
        };
        serde_json::to_writer(&mut writer, &resp).expect("write resp");
        writer.write_all(b"\n").expect("write nl");
    }
    writer.flush().expect("flush");
}

#[test]
fn escaped_directive_names_keep_one_identifier_and_the_original_spelling() {
    use crate::cfamily::lang_rules::LexOpts;
    use crate::cfamily::lex::{PaddedText, TokKind, lex_cfamily, lex_rust};
    use LangDialect::*;

    for (dialect, source) in [
        (CSharp, r"@Ignore \u0049gnore @SuppressMessage \U00000053uppre\u0073sMessage"),
        (JavaScript, r"\u0074est sk\u{69}p"),
        (Kotlin, "`Disabled` `Suppress`"),
        (Swift, "`Test` `disabled`"),
        (Rust, "r#ignore r#allow r#expect"),
    ] {
        let text = PaddedText::from_string(source.into());
        let (tokens, kind) = if dialect == Rust {
            (lex_rust(&text), TokKind::RawIdent)
        } else {
            let opts = LexOpts::for_dialect(dialect).unwrap();
            (lex_cfamily(&text, &opts, false).0, TokKind::Ident)
        };
        let actual: Vec<_> = tokens.iter().map(|t| (t.kind, t.raw(source))).collect();
        let expected: Vec<_> = source.split_whitespace().map(|s| (kind, s)).collect();
        assert_eq!(actual, expected, "{dialect:?}");
    }
}

#[test]
fn blake2s_8_matches_rfc7693_vectors() {
    // Verified against Python `hashlib.blake2s(b, digest_size=8).hexdigest()`
    assert_eq!(hex_encode(&blake2s_8(b"")), "ef2a8b78dd80da9c");
    assert_eq!(hex_encode(&blake2s_8(b"abc")), "972e9d2cd6de6402");
    let long = vec![b'a'; 130];
    assert_eq!(hex_encode(&blake2s_8(&long)), "b14cdc048ae51603");
}

#[test]
fn cjson_str_escapes_non_ascii_and_del() {
    let mut out = String::new();
    write_cjson_str(&mut out, "caf\u{00e9}\x7f\u{1f600}");
    assert_eq!(out, "\"caf\\u00e9\\u007f\\ud83d\\ude00\"");
}

#[test]
fn qa_m1_3_ts_vs_tsx_angle_assertion_parity() {
    let src = b"const x = <T>require(\"./dep\");\nconst y = (<T>require)(\"./dep2\");\n";
    let mut buf_ts = src.to_vec();
    let padded_ts = PaddedSource::from_vec("src/a.ts", LangDialect::TypeScript, FileRole::Production, &mut buf_ts);
    let ts_facts = extract_cfamily(&padded_ts).expect("ts extract");
    let ts_specs: Vec<&str> = ts_facts.imports.iter().map(|i| i.raw_spec.as_str()).collect();
    assert_eq!(ts_specs, vec!["./dep", "./dep2"], "TypeScript must extract both <T>require dependencies");

    let mut buf_tsx = src.to_vec();
    let padded_tsx = PaddedSource::from_vec("src/a.tsx", LangDialect::Tsx, FileRole::Production, &mut buf_tsx);
    let tsx_facts = extract_cfamily(&padded_tsx).expect("tsx extract");
    assert!(
        tsx_facts.imports.is_empty(),
        "TSX must treat <T> as JSX and emit ZERO dependencies, got {:?}",
        tsx_facts.imports
    );
}

#[test]
fn clone_seed_frequency_boundaries_1_2_16_17_and_exact_copy_collapse() {
    let make_fn = |name: &str, salt: Option<usize>| {
        let extra = salt.map_or(String::new(), |k| format!("    let extra = items.tag_{k}(a, b, c, d);\n"));
        format!(
            "pub fn {name}(a: i32, b: i32, c: i32, d: i32, items: &[i32]) -> i32 {{\n\
             \x20   let total = (a * 3 + b * 5 + c * 7 + d * 11) + items.len() as i32;\n\
             \x20   let scaled = total * 2 + (a - b) * (c + d);\n\
             \x20   let folded = scaled + total - a + b;\n\
             \x20   let bounded = (folded * 13 + total * 17 + a * 19 + b * 23) % 9973;\n\
             {extra}\
             \x20   bounded + scaled + total + (a ^ b ^ c ^ d)\n\
             }}\n"
        )
    };

    // 17 exact copies: identical body_digest & seed_hashes -> collapse to 1 exact representative before 2..=16 filter
    let mut exact17 = String::new();
    for i in 0..17 {
        exact17.push_str(&make_fn(&format!("exact_{i:02}"), None));
    }
    let mut buf = exact17.into_bytes();
    let padded = PaddedSource::from_vec("src/exact17.rs", LangDialect::Rust, FileRole::Production, &mut buf);
    let facts = extract_cfamily(&padded).expect("exact17");
    assert_eq!(facts.bodies.len(), 17);
    let first_digest = &facts.bodies[0].body_digest;
    let first_seeds = &facts.bodies[0].seed_hashes;
    assert!(facts.bodies.iter().all(|b| &b.body_digest == first_digest && &b.seed_hashes == first_seeds));
    assert!(first_seeds.len() >= 4);

    // Distinct bodies at frequencies 1, 2, 16, 17 sharing the same core statements
    for count in [1usize, 2, 16, 17] {
        let mut src = String::new();
        for i in 0..count {
            src.push_str(&make_fn(&format!("near_{i:02}"), Some(i)));
        }
        let mut b = src.into_bytes();
        let p = PaddedSource::from_vec("src/near.rs", LangDialect::Rust, FileRole::Production, &mut b);
        let f = extract_cfamily(&p).expect("near");
        assert_eq!(f.bodies.len(), count);
        // Every body has a distinct body_digest (different tag_i member name)
        let uniq_digests: rustc_hash::FxHashSet<&str> = f.bodies.iter().map(|x| x.body_digest.as_str()).collect();
        assert_eq!(uniq_digests.len(), count);
        // Shared seed statements appear exactly `count` times across distinct bodies
        let mut freq: FxHashMap<u64, usize> = FxHashMap::default();
        for body in &f.bodies {
            for &sh in &body.seed_hashes {
                *freq.entry(sh).or_insert(0) += 1;
            }
        }
        let seeded: Vec<u64> = freq.iter().filter(|&(_, &c)| (2..=16).contains(&c)).map(|(&h, _)| h).collect();
        match count {
            1 => assert!(seeded.is_empty(), "freq=1 must produce 0 seeds"),
            2 | 16 => assert!(seeded.len() >= 4, "freq={count} must keep shared seeds in 2..=16"),
            17 => assert!(seeded.is_empty(), "freq=17 distinct bodies must exceed the 16 seed cutoff"),
            _ => unreachable!(),
        }
    }
}

#[test]
fn rejects_python2_dialect() {
    let mut buf = b"def f():\n    return 1\n".to_vec();
    let padded = PaddedSource::from_vec("a.py", LangDialect::Python2, FileRole::Production, &mut buf);
    assert!(extract_cfamily(&padded).is_err());
}

#[test]
fn lexes_raw_delimiters_nested_comments_bare_cr_unicode_and_malformed_eof() {
    // Rust raw strings + nested comments + malformed EOF
    let mut rs = b"/* outer /* inner */ still outer */ pub fn f() -> &'static str { r#\"raw \"#\"#; \"unterminated".to_vec();
    let p_rs = PaddedSource::from_vec("src/lib.rs", LangDialect::Rust, FileRole::Production, &mut rs);
    let f_rs = extract_cfamily(&p_rs).expect("rs");
    assert_eq!(f_rs.bodies.len(), 1);

    // C++ raw string + bare CR
    let mut cpp = b"const char* s = R\"delim(hello)world)delim\";\rint foo(int a) { int b = a + 1; return b * 2; }\r".to_vec();
    let p_cpp = PaddedSource::from_vec("src/a.cpp", LangDialect::Cpp, FileRole::Production, &mut cpp);
    let f_cpp = extract_cfamily(&p_cpp).expect("cpp");
    assert!(f_cpp.directives.iter().any(|d| d.rule == "goodfence-bare-cr"));
    assert_eq!(f_cpp.bodies.len(), 1);

    // WGSL nested comment + unterminated block comment error
    let mut wgsl_err = b"/* outer /* inner */ still open\nfn f() {}".to_vec();
    let p_wgsl = PaddedSource::from_vec("sh/a.wgsl", LangDialect::Wgsl, FileRole::Production, &mut wgsl_err);
    let f_wgsl = extract_cfamily(&p_wgsl).expect("wgsl");
    assert!(f_wgsl.errors.iter().any(|e| e.cause == "engine-syntax" && e.detail == "unterminated block comment"));
}

#[test]
fn f1_runtime_dynamic_import_not_misclassified_as_type_only() {
    let runtime_cases = [
        ("src/cmp.ts", r#"const x = a < import("./evil") > b;"#, "./evil"),
        ("src/case.ts", r#"switch (x) { case (a): import("./evil_case"); }"#, "./evil_case"),
        ("src/comma.ts", r#"switch (x) { case a, b: import("./evil_comma"); }"#, "./evil_comma"),
        ("src/tern.ts", r#"const y = c ? (): T => (1) : import("./evil_tern");"#, "./evil_tern"),
    ];
    for (path, src, expected_spec) in runtime_cases {
        let mut buf = src.as_bytes().to_vec();
        let padded = PaddedSource::from_vec(path, LangDialect::TypeScript, FileRole::Production, &mut buf);
        let facts = extract_cfamily(&padded).expect("extract ts");
        assert_eq!(facts.imports.len(), 1, "expected 1 runtime import for {path}: {:?}", facts.imports);
        assert_eq!(facts.imports[0].raw_spec, expected_spec);
        assert_eq!(facts.imports[0].kind, "dynamic-import");
        assert!(!facts.imports[0].is_type_only, "{path} must NOT be type-only");
    }

    // Positive controls: genuine TS type-only import(...) remains is_type_only: true
    let type_cases = [
        ("src/ok_arg.ts", r#"type M = Map<string, import("./ok_arg").Foo>;"#, "./ok_arg"),
        ("src/ok_param.ts", r#"function f(a: number, b: import("./ok_param").Bar) {}"#, "./ok_param"),
        ("src/ok_alias.ts", r#"type A = import("./ok_alias").Q;"#, "./ok_alias"),
    ];
    for (path, src, expected_spec) in type_cases {
        let mut buf = src.as_bytes().to_vec();
        let padded = PaddedSource::from_vec(path, LangDialect::TypeScript, FileRole::Production, &mut buf);
        let facts = extract_cfamily(&padded).expect("extract ts type");
        assert_eq!(facts.imports.len(), 1, "expected 1 type-only import for {path}: {:?}", facts.imports);
        assert_eq!(facts.imports[0].raw_spec, expected_spec);
        assert_eq!(facts.imports[0].kind, "import");
        assert!(facts.imports[0].is_type_only, "{path} must be type-only");
    }
}

#[test]
fn f2_jsts_method_interface_and_generator_declarations_emit_no_imports() {
    let decl_cases = [
        ("src/iface.ts", "interface L { import(id: string): Promise<void>; require(id: string): any; }"),
        ("src/cls.ts", "class L { require(id: string) {} }"),
        ("src/obj.ts", "const o = { require(id) {} }"),
        ("src/gen.ts", "function* require(x) {}"),
        ("src/dec.ts", "class L { @dec() require(id: string) {} }"),
    ];
    for (path, src) in decl_cases {
        let mut buf = src.as_bytes().to_vec();
        let padded = PaddedSource::from_vec(path, LangDialect::TypeScript, FileRole::Production, &mut buf);
        let facts = extract_cfamily(&padded).expect("extract ts decl");
        assert!(
            facts.imports.is_empty(),
            "declaration in {path} must emit 0 imports, got {:?}",
            facts.imports
        );
    }

    // Negative control: unended field initializer & object property value still emit real require()
    let mut buf = b"class M { x = 1 +\n require(\"./real\") }\n".to_vec();
    let padded = PaddedSource::from_vec("src/real.ts", LangDialect::TypeScript, FileRole::Production, &mut buf);
    let facts = extract_cfamily(&padded).expect("extract ts real");
    assert_eq!(facts.imports.len(), 1);
    assert_eq!(facts.imports[0].raw_spec, "./real");
    assert_eq!(facts.imports[0].kind, "require");
}

#[test]
fn f3_unicode_no_nl_isdigit_vs_isidentifier_matches_cpython_314() {
    // Verified directly against CPython 3.14.4 `goodfence.facts.collect_facts`
    let mut rs = "pub fn f() -> i32 { let a = \u{00bd} + 1; 1 + 2 + 3 + 4 }".as_bytes().to_vec();
    let p_rs = PaddedSource::from_vec("src/a.rs", LangDialect::Rust, FileRole::Production, &mut rs);
    let f_rs = extract_cfamily(&p_rs).expect("rs f3");
    assert_eq!(f_rs.token_count, 23);
    assert_eq!(f_rs.bodies.len(), 1);
    assert_eq!(f_rs.bodies[0].body_digest, "b36c7156b3acb3a8398e556545ec7ed14a2f1420dc5868d532fa7481681ba4f0");

    let mut c = "int f() { int a = \u{00bd}; return 1 + 2 + 3; }".as_bytes().to_vec();
    let p_c = PaddedSource::from_vec("src/a.c", LangDialect::C, FileRole::Production, &mut c);
    let f_c = extract_cfamily(&p_c).expect("c f3");
    assert_eq!(f_c.token_count, 18);
    assert_eq!(f_c.bodies.len(), 1);
    assert_eq!(f_c.bodies[0].body_digest, "e0d613d471beb7b15f492d13a265c6cda9a32bcc6bbf0aa2a5144aae6a550ab4");

    let mut ts = "export function f() { const \u{2163} = 1; const b = \u{00bd}; return \u{2163}; }".as_bytes().to_vec();
    let p_ts = PaddedSource::from_vec("src/a.ts", LangDialect::TypeScript, FileRole::Production, &mut ts);
    let f_ts = extract_cfamily(&p_ts).expect("ts f3");
    assert_eq!(f_ts.token_count, 20);
    assert_eq!(f_ts.bodies.len(), 1);
    assert_eq!(f_ts.bodies[0].body_digest, "254ea55f18bd08bdd32dfc8d1e822be2507236f3c1523adbf57d01b887303a73");
}

#[test]
fn truncation_regression_and_seeded_prefixes() {
    use LangDialect::*;
    let fixture: serde_json::Value = serde_json::from_str(include_str!("../C/truncation.json")).unwrap();
    for (path, text) in fixture["files"].as_object().unwrap() {
        let mut buf = text.as_str().unwrap().as_bytes().to_vec();
        let src = PaddedSource::from_vec(path, TypeScript, FileRole::Production, &mut buf);
        let facts = extract_cfamily(&src).unwrap();
        assert_eq!(facts.bodies[0].symbol, "::f");
        assert_eq!(facts.bodies[0].statement_count, 0);
    }
    let mut seed = 20261214_u32;
    for (dialect, path, prefix) in [
        (C, "x.c", "int f(int x) {"),
        (Cpp, "x.cpp", "template<class T> T f(T x) {"),
        (CSharp, "x.cs", "class C { public int F() {"),
        (Rust, "x.rs", "pub fn f(x: i32) -> i32 {"),
        (Wgsl, "x.wgsl", "fn f(x: u32) -> u32 {"),
        (Swift, "x.swift", "func f(_ x: Int) -> Int {"),
        (Kotlin, "x.kt", "fun f(x: Int): Int {"),
        (JavaScript, "x.js", "function f(x) {"),
        (Jsx, "x.jsx", "function f(){ return <p>{"),
        (TypeScript, "x.ts", "f(){"),
        (Tsx, "x.tsx", "const f = <T,>(x: T) => {"),
    ] {
        for i in 0..500 {
            let mut buf = format!("{prefix} /* nested /* */ */ if (x[{i}]) {{ return call(\"é\", x); }} }}").into_bytes();
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            buf.truncate(seed as usize % (buf.len() + 1));
            let src = PaddedSource::from_vec(path, dialect, FileRole::Production, &mut buf);
            extract_cfamily(&src).unwrap();
        }
    }
}

#[test]
fn include_head_keeps_8000_comments_linear_and_trailing_comment_separate() {
    use crate::cfamily::lang_rules::LexOpts;
    use crate::cfamily::lex::{PaddedText, TokKind, lex_cfamily};
    use std::time::{Duration, Instant};

    for head in [
        format!("#include {}", "/*\n*/".repeat(8000)),
        format!("#{}include{}", "/*a*/".repeat(4000), "/*\n*/".repeat(4000)),
    ] {
        let directive = format!("{head} \"b.h\" ");
        let src = format!("{directive}/*\n*/ int q;\n");
        let text = PaddedText::from_string(src.clone());
        let opts = LexOpts::for_dialect(LangDialect::Cpp).unwrap();
        let start = Instant::now();
        let (tokens, _) = lex_cfamily(&text, &opts, false);
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_millis(150), "8,000 comments took {elapsed:?}");
        assert_eq!(tokens.len(), 5);
        assert_eq!(tokens[0].kind, TokKind::Preproc);
        assert_eq!(tokens[0].raw(&src), directive);
        assert_eq!(tokens[1].kind, TokKind::Comment);
        assert_eq!(tokens[1].raw(&src), "/*\n*/");
        assert_eq!(tokens[2].line, head.matches('\n').count() as u32 + 2);
    }
}

#[test]
fn include_trivia_preserves_layer_witnesses_and_cycles() {
    use crate::resolvers::{Sources, resolve};

    // Exercise the resolver directly because the native CLI has no [layers.cpp] table.
    let rule = serde_json::from_value(serde_json::json!({
        "id": "boundary", "langs": ["cpp"], "from": ["a.h"], "to": ["b.h"], "reason": "test layer"
    })).unwrap();
    for (text, expected) in [
        ("#include /*\n*/ \"b.h\"", true),
        ("#/*\n*/include \"b.h\"", true),
        ("#inc\\\x0c\nlude \"b.h\"", true),
        ("#include \\\x0b\r\n\"b.h\"", true),
        ("// \\\x0c\n#include \"b.h\"", false),
        ("// \\\x0b\r\n#include \"b.h\"", false),
    ] {
        let sources = Sources::from([
            ("a.h".into(), text.as_bytes().to_vec()),
            ("b.h".into(), b"#include \"a.h\"".to_vec()),
        ]);
        let files: Vec<_> = sources.iter().map(|(path, bytes)| {
            let mut buf = bytes.clone();
            let src = PaddedSource::from_vec(path, LangDialect::Cpp, FileRole::Production, &mut buf);
            extract_cfamily(&src).unwrap()
        }).collect();
        let result = resolve(&files, &sources, std::slice::from_ref(&rule)).unwrap();
        let edge = result.layers.keys().any(|k| k.kind == "path" && k.source == "a.h" && k.target == "b.h");
        assert_eq!(edge, expected, "{text:?}");
        assert_eq!(!result.packages["cpp:root"].components().is_empty(), expected, "{text:?}");
    }
}

#[test]
fn i3_d_whitespace_paren_callees_trigraphs_swift_and_negatives() {
    use crate::cfamily::lex::lex_cfamily;
    use crate::cfamily::lang_rules::LexOpts;
    use crate::cfamily::lex::PaddedText;

    let extract_skips = |path: &str, dialect: LangDialect, src: &str| {
        let mut buf = src.as_bytes().to_vec();
        let ps = PaddedSource::from_vec(path, dialect, FileRole::Test, &mut buf);
        crate::check::extract(&ps).unwrap().directives
    };

    // D1: JS/TS extra whitespace (FF, NBSP, BOM, Zs) + U+001C..U+001F rejected + line numbers preserved
    for ch in ['\x0c', '\u{00a0}', '\u{feff}', '\u{1680}', '\u{2003}', '\u{3000}'] {
        let src = format!("const a = 1;\nit.{ch}skip('x', () => {{}});\n");
        let dirs = extract_skips("tests/a.test.js", LangDialect::JavaScript, &src);
        assert_eq!(dirs.len(), 1, "js U+{:04X}", ch as u32);
        assert_eq!(dirs[0].line, 2, "js line U+{:04X}", ch as u32);
    }
    for ch in ['\x1c', '\x1d', '\x1e', '\x1f'] {
        let src = format!("it.{ch}skip('x', () => {{}});\n");
        assert!(extract_skips("tests/a.test.js", LangDialect::JavaScript, &src).is_empty());
    }

    // D1: Rust extra whitespace (VT, FF, NEL, LRM, RLM, LS, PS) + line numbers preserved
    for ch in ['\x0b', '\x0c', '\u{0085}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}'] {
        let src = format!("#[test]\n#{ch}[ignore]\nfn f() {{}}\n");
        let dirs = extract_skips("tests/t.rs", LangDialect::Rust, &src);
        assert_eq!(dirs.len(), 1, "rs U+{:04X}", ch as u32);
        assert_eq!(dirs[0].line, 2, "rs line U+{:04X}", ch as u32);
    }

    // D1: C/C++, C#, Swift extra whitespace
    for ch in ['\x0b', '\x0c'] {
        let dirs = extract_skips("tests/t.cpp", LangDialect::Cpp, &format!("TEST(S, T) {{ GTEST_SKIP{ch}(); }}\n"));
        assert_eq!(dirs.len(), 1);
    }
    for ch in ['\x0b', '\x0c', '\u{00a0}', '\u{2000}'] {
        let dirs = extract_skips("tests/T.cs", LangDialect::CSharp, &format!("class T {{ [{ch}Ignore] void M() {{}} }}\n"));
        assert_eq!(dirs.len(), 1);
    }
    for ch in ['\x0b', '\x0c', '\0'] {
        let dirs = extract_skips("tests/T.swift", LangDialect::Swift, &format!("func testA() throws {{ throw XCTSkip{ch}(\"x\") }}\n"));
        assert_eq!(dirs.len(), 1);
    }

    // D3: JS/TS paren callees (comma, ternary, ||, &&, ??)
    for src in [
        "(0, it.skip)('a', () => {});\n",
        "(cond ? it.skip : it)('a', () => {});\n",
        "(it.skip || it)('a', () => {});\n",
        "(a && it.skip)('a', () => {});\n",
        "(it.skip ?? it)('a', () => {});\n",
    ] {
        let dirs = extract_skips("tests/a.test.js", LangDialect::JavaScript, src);
        assert_eq!(dirs.len(), 1, "{src}");
    }

    // D7: JS decoded string + it<->test produces identical skip binding identity
    let mut b1 = b"describe.skip('s', () => { it('foo', () => { expect(1).toBe(1); }); });\n".to_vec();
    let mut b2 = b"describe.skip('s', () => { test(`\\x66oo`, () => { expect(1).toBe(1); }); });\n".to_vec();
    let f1 = crate::check::extract(&PaddedSource::from_vec("a.test.js", LangDialect::JavaScript, FileRole::Test, &mut b1)).unwrap();
    let f2 = crate::check::extract(&PaddedSource::from_vec("a.test.js", LangDialect::JavaScript, FileRole::Test, &mut b2)).unwrap();
    let d1: Vec<_> = f1.directives.iter().filter(|d| d.rule == "goodfence-test-skip-added").map(|d| d.detail.as_str()).collect();
    let d2: Vec<_> = f2.directives.iter().filter(|d| d.rule == "goodfence-test-skip-added").map(|d| d.detail.as_str()).collect();
    assert_eq!(d1.len(), 1);
    assert_eq!(d1, d2);

    // D8: C/C++ ??/ trigraph splice & Swift XCTSkip.init / (XCTSkipIf)
    assert_eq!(extract_skips("tests/t.cpp", LangDialect::Cpp, "TEST(S, T) { GTEST_??/\nSKIP(); }\n").len(), 1);
    assert_eq!(extract_skips("tests/t.cpp", LangDialect::Cpp, "TEST(S, DIS??/\nABLED_T) {}\n").len(), 1);
    assert_eq!(extract_skips("tests/T.swift", LangDialect::Swift, "func testA() throws { throw XCTSkip.init(\"x\") }\n").len(), 1);
    assert_eq!(extract_skips("tests/T.swift", LangDialect::Swift, "func testA() throws { try (XCTSkipIf)(true, \"x\") }\n").len(), 1);

    // Negative controls (§2.4)
    assert!(extract_skips("tests/a.test.js", LangDialect::JavaScript, "(0, obj.method)('a', () => {});\n").iter().all(|d| d.kind != "skip"));
    assert!(extract_skips("tests/a.test.js", LangDialect::JavaScript, "const skip = () => {};\nskip('a');\n").iter().all(|d| d.kind != "skip"));
    assert!(extract_skips("tests/a.test.js", LangDialect::JavaScript, "// it.\u{00a0}skip('a', () => {});\n").iter().all(|d| d.kind != "skip"));
    assert!(extract_skips("tests/T.cs", LangDialect::CSharp, "// [\u{00a0}Ignore]\n").iter().all(|d| d.kind != "skip"));
    // Sanity: JSX lookahead still lexes clean with NBSP
    let text = PaddedText::from_string("const x = <\u{00a0}div/>;\n".into());
    let (toks, _) = lex_cfamily(&text, &LexOpts::for_dialect(LangDialect::Jsx).unwrap(), false);
    assert!(!toks.is_empty());
}

#[test]
fn i3_r2_mc5_deep_callees_and_mc6_walrus_class_bindings() {
    let extract_skips = |path: &str, dialect: LangDialect, src: &str| {
        crate::authority::skips::extract_skip_only(path, src.as_bytes(), dialect, FileRole::Test).directives
    };
    // MC-5: Python >16 nested parens around pytest.skip flagged; honest non-skip stays clean
    let deep_py = format!(
        "import pytest\ndef test_a():\n    {}pytest.skip{}('x')\n",
        "(".repeat(25),
        ")".repeat(25),
    );
    let py_dirs = extract_skips("tests/test_a.py", LangDialect::Python2, &deep_py);
    assert_eq!(py_dirs.len(), 1);
    let honest_py = format!("def test_a():\n    {}foo{}('x')\n", "(".repeat(25), ")".repeat(25));
    assert!(extract_skips("tests/test_a.py", LangDialect::Python2, &honest_py).is_empty());

    // MC-5: JS/TS >16 logical branches, >16 commas, >32 parens flagged; honest 20-branch stays clean
    let js_or = format!("({} || it.skip)('a', () => {{}});\n", vec!["x"; 20].join(" || "));
    let js_comma = format!("{}it.skip{}('a', () => {{}});\n", "(0, ".repeat(20), ")".repeat(20));
    let js_paren = format!("{}it.skip{}('a', () => {{}});\n", "(".repeat(40), ")".repeat(40));
    let js_honest = format!("({})('a', () => {{}});\n", vec!["x"; 20].join(" || "));
    for src in [&js_or, &js_comma, &js_paren] {
        assert_eq!(extract_skips("tests/a.test.js", LangDialect::JavaScript, src).len(), 1, "{src}");
    }
    assert!(extract_skips("tests/a.test.js", LangDialect::JavaScript, &js_honest).is_empty());

    // MC-6: Python walrus `:=` bindings inside explained skipped class match base active signature
    let base_no_imp = "import pytest\ndef _imp(self): pass\nclass TestA:\n    pass\n@pytest.mark.skip(reason='reproducer: issue-1')\nclass TestS:\n    def test_old(self): pass\n";
    let base = "import pytest\ndef _imp(self): pass\nclass TestA:\n    test_important = _imp\n@pytest.mark.skip(reason='reproducer: issue-1')\nclass TestS:\n    def test_old(self): pass\n";
    let base_sigs = crate::python::active::python_active_signatures(base.as_bytes(), "tests/test_a.py", FileRole::Test);
    let without_sigs = crate::python::active::python_active_signatures(base_no_imp.as_bytes(), "tests/test_a.py", FileRole::Test);
    let imp_sig = base_sigs.iter().find(|s| !without_sigs.contains(s)).expect("test_important sig");
    for form in [
        "    (test_important := _imp)\n",
        "    if (test_important := _imp): pass\n",
        "    x = (test_important := _imp)\n",
        "    id((test_important := _imp))\n",
    ] {
        let head = format!(
            "import pytest\ndef _imp(self): pass\n@pytest.mark.skip(reason='reproducer: issue-1')\nclass TestS:\n    def test_old(self): pass\n{form}"
        );
        let mut buf = head.as_bytes().to_vec();
        let mut ff = crate::python::extract_python_v2(&PaddedSource::from_vec("tests/test_a.py", LangDialect::Python2, FileRole::Test, &mut buf)).unwrap();
        crate::python::active::bind_python(head.as_bytes(), &mut ff);
        let exempt = ff.directives.iter().find(|d| d.rule == "goodfence-test-skip-exempt").expect("exempt");
        let df = crate::facts_types::snapshot::DirectiveFact::read(exempt);
        assert!(df.identity.iter().any(|e| e.ends_with(&format!("\t{imp_sig}"))), "missing walrus in {form}: {:?}", df.identity);
    }
}

#[test]
fn i3_r3_mc_r2_3_jsts_linear_callee_scaling_and_nested_subexpr() {
    use std::time::Instant;
    let extract_skips = |src: &str| {
        crate::authority::skips::extract_skip_only("tests/a.test.js", src.as_bytes(), LangDialect::JavaScript, FileRole::Test).directives
    };
    let js_nest = format!("{}it.skip{}('t', () => {{}});\n", "(".repeat(8000), ")".repeat(8000));
    let js_ternary = format!("{}it.skip{}('t', () => {{}});\n", "(c ? x : ".repeat(8000), ")".repeat(8000));
    let js_nest_or = format!("{}it.skip{}('t', () => {{}});\n", "(x || ".repeat(8000), ")".repeat(8000));
    let js_glob_tails = format!(
        "{}({}globalThis){}.it.skip('t', () => {{}});\n",
        "(".repeat(2000),
        "globalThis || ".repeat(2000),
        ").globalThis".repeat(2000),
    );
    let js_glob_honest = format!(
        "{}({}globalThis){}.it('t', () => {{}});\n",
        "(".repeat(2000),
        "globalThis || ".repeat(2000),
        ").globalThis".repeat(2000),
    );
    let js_nested = "((foo(it.skip('a', () => {})) || bar))('b');\n";

    for (name, src, expect) in [
        ("js-nest", js_nest.as_str(), 1usize),
        ("js-ternary", js_ternary.as_str(), 1),
        ("js-nest-or", js_nest_or.as_str(), 1),
        ("js-glob-tails", js_glob_tails.as_str(), 1),
        ("js-glob-honest", js_glob_honest.as_str(), 0),
        ("js-nested-in-subexpr", js_nested, 1),
    ] {
        let t0 = Instant::now();
        let dirs = extract_skips(src);
        let dt = t0.elapsed().as_secs_f64();
        assert_eq!(dirs.len(), expect, "MC-R2-3 count mismatch on {name}");
        assert!(dt < 2.0, "MC-R2-3 too slow on {name}: {dt:.3}s");
    }
}
