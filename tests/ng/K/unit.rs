use super::*;
use FileRole::{Production, Test};
use LangDialect::{Python2, Tsx, TypeScript};

#[test]
fn keys_separate_storage_roles_dialects_and_raw_transforms() {
    let storage = Some(&[1; 32]);
    let k = key(b"test", storage, TypeScript, Production, "src/a.ts");
    assert_eq!(k, key(b"test", storage, TypeScript, Production, "src/b.ts"));
    assert_ne!(k, key(b"test", storage, TypeScript, Production, "e2e/a.ts"));
    assert_ne!(
        key(b"test", storage, LangDialect::Swift, Production, "Sources/A.swift"),
        key(b"test", storage, LangDialect::Swift, Production, "AppTests/A.swift"),
    );
    assert_ne!(k, key(b"test", Some(&[2; 32]), TypeScript, Production, "src/a.ts"));
    assert_ne!(k, key(b"test", storage, Tsx, Production, "src/a.tsx"));
    assert_ne!(k, key(b"test", storage, TypeScript, Test, "tests/a.ts"));
    assert_ne!(k, key(b"test", None, TypeScript, Production, "src/a.ts"));
}

#[test]
fn both_storage_timestamps_must_strictly_precede_the_index() {
    let mut cache = Cache::default();
    cache.old.idx_mtime_ns = 10;
    cache.old.idx_change_time_ns = 20;
    assert!(cache.is_settled(9, 19));
    assert!(!cache.is_settled(10, 19));
    assert!(!cache.is_settled(9, 20));
    assert!(!cache.is_settled(11, 21));
}

#[test]
fn normalized_stream_round_trip_and_bounded_decode() {
    let mut raw = b"import sys\ndef twice(a):\n    b = a + a\n    return b\n".to_vec();
    let src = PaddedSource::from_vec("", Python2, Production, &mut raw);
    let mut facts = crate::python::extract_python_v2(&src).unwrap();
    assert!(!facts.bodies[0].statements.is_empty());
    facts.imports[0].kind.uncertain = true;
    facts.test_integrity.marks = vec![2, 2];
    facts.test_integrity.tests.push(TestFact { name: "t".into(), line: 3, asserts: 2, skipped: true, explained: true, no_reason: true, guarded: true, tokens: [u64::MAX, 1].into(), body: "b".into() });
    let (offsets, declarations) = crate::resolvers::lexical(&facts, src.data);
    let entry = Entry {
        digest: *blake3::hash(src.data).as_bytes(),
        size: src.data.len() as u32,
        facts,
        offsets,
        declarations,
    };
    let bytes = encode(&entry);
    assert_eq!(decode(&bytes, Python2, Production).unwrap().facts, entry.facts);
    assert!(decode(&bytes, Python2, Test).is_none());
    for i in 0..bytes.len() {
        assert!(decode(&bytes[..i], Python2, Production).is_none());
    }
    let mut malformed = bytes;
    malformed[38..42].fill(255);
    assert!(decode(&malformed, Python2, Production).is_none());
}

#[test]
fn import_scopes_survive_binary_replay() {
    let mut raw =
        b"import first\ndef f(): import local\nif TYPE_CHECKING: import types\n__import__('lazy')\n".to_vec();
    let src = PaddedSource::from_vec("src/a.py", Python2, Production, &mut raw);
    let facts = crate::python::extract_python_v2(&src).unwrap();
    assert_eq!(facts.imports.len(), 4);
    let mut bytes = Vec::new();
    facts.imports.put(&mut bytes);
    let replay = Vec::<ImportFact>::read(&mut bytes.as_slice()).unwrap();
    assert_eq!(replay, facts.imports);
    let scopes: std::collections::BTreeSet<_> = replay
        .iter()
        .map(|i| serde_json::json!(i)["scope"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        scopes,
        ["Module", "Function", "TypeChecking", "Dynamic"]
            .map(String::from)
            .into()
    );
}

#[test]
fn cache_v3_keeps_directive_identity_sparse_lines_and_reproducer_support() {
    let mut raw = DirectiveFact {
        kind: "skip".into(),
        rule: "goodfence-test-skip-added".into(),
        line: 1,
        end_line: 4,
        detail: "display".into(),
    };
    let binding = snapshot::DirectiveFact {
        reproducer: true,
        identity: vec!["independent of display".into()],
        lines: vec![1, 4],
        shared: vec![4],
    };
    binding.attach(&mut raw);
    let mut buf = vec![];
    raw.put(&mut buf);
    let decoded = DirectiveFact::read(&mut buf.as_slice()).unwrap();
    assert_eq!(binding, snapshot::DirectiveFact::read(&decoded));
    assert_eq!(snapshot::DirectiveFact::split(&decoded).1, "display");
    assert!(DirectiveFact::read(&mut &buf[..buf.len() - 1]).is_none());
    let script = |d: snapshot::LangDialect| key(b"same", None, d, Test, "tests/a.sh");
    assert_ne!(
        script(snapshot::LangDialect::Shell),
        script(snapshot::LangDialect::PowerShell)
    );
}

#[test]
fn cache_v3_round_trips_nonempty_test_integrity_facts() {
    let mut raw = b"def test_ok(x):\n    assert x == 1\n\ndef test_bad():\n    assert True\n".to_vec();
    let src = PaddedSource::from_vec("tests/test_roundtrip.py", Python2, Test, &mut raw);
    let mut facts = crate::python::extract_python_v2(&src).unwrap();
    facts.test_integrity = crate::authority::test_integrity::analyze_bytes(
        "tests/test_roundtrip.py",
        src.data,
        Python2,
    );
    assert_eq!(facts.test_integrity.active_tests, 1);
    assert_eq!(facts.test_integrity.assert_calls, 1);
    assert_eq!(facts.test_integrity.gutted.len(), 1);
    assert_eq!(facts.test_integrity.active_names.len(), 2);
    let (offsets, declarations) = crate::resolvers::lexical(&facts, src.data);
    let entry = Entry {
        digest: *blake3::hash(src.data).as_bytes(),
        size: src.data.len() as u32,
        facts,
        offsets,
        declarations,
    };
    let bytes = encode(&entry);
    let replayed = decode(&bytes, Python2, Test).unwrap();
    assert_eq!(replayed.facts.test_integrity, entry.facts.test_integrity);
    for cut in 0..bytes.len() {
        assert!(decode(&bytes[..cut], Python2, Test).is_none());
    }
}
