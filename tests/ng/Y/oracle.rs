#![forbid(unsafe_code)]
use goodfence_native::{
    facts_types::{FileRole, LangDialect, PaddedSource},
    python::{decode_cookie, extract_python, extract_python_v2},
    types::ErrorKind,
};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let (rel, test, mut bytes): (String, bool, Vec<u8>) =
            serde_json::from_str(&line.unwrap()).unwrap();
        let role = if test {
            FileRole::Test
        } else {
            FileRole::Production
        };
        let src = PaddedSource::from_vec(&rel, LangDialect::Python2, role, &mut bytes);
        if let Some(tag) = std::env::args().nth(1) {
            let err = extract_python(&src, &tag).unwrap_err();
            assert_eq!(err.kind, ErrorKind::UnsupportedOnPlatform);
            std::process::exit(2);
        }
        let facts = extract_python_v2(&src).unwrap();
        println!(
            "{}",
            serde_json::to_string(&(facts, decode_cookie(src.data))).unwrap()
        );
    }
}
