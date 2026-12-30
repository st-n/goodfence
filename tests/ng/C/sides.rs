//! What languages without a reader do, and what the others get to see.
use super::*;
use crate::resolvers::{LANGUAGES, LayerError, Resolution, ctx::Read};
use std::sync::Mutex;

fn config(text: &str) -> FenceResult<Config> {
    Config::parse(&Sources::from([(FILES[0].into(), text.as_bytes().to_vec())]))
}

const RULE: &str = "[[layers.forbid]]\nid = \"r\"\nfrom = [\"**\"]\nto = [\"**\"]\nreason = \"no\"\n";

#[test]
fn every_reader_is_known() {
    let ids: BTreeSet<_> = LANGUAGES.iter().map(|language| language.id()).collect();
    assert_eq!(ids, BTreeSet::from(["cpp", "csharp", "gdshader", "hlsl", "jsts", "wgsl"]));
    let (cfg, listing) = Default::default();
    let (sources, offsets) = Default::default();
    let mut nothing = Nothing;
    let read = Mutex::new(Side::Candidate(&mut nothing));
    let ctx = resolvers::ctx::Ctx { files: &[], cfg: &cfg, listing: &listing, read: &read, includes: &|_| true, unity: None };
    assert!(resolvers::in_tree(ctx, &sources, &offsets).is_ok());
}

#[test]
fn a_rule_for_csharp_needs_no_table() {
    config(&format!("{RULE}langs = [\"csharp\"]\n")).unwrap();
}

struct Nothing;
impl extra_skips::ExtraSource for Nothing {
    fn cand(&self, _: &str) -> FenceResult<Option<std::borrow::Cow<'_, [u8]>>> {
        Err(crate::git::churn())
    }
    fn base(&self, _: &str) -> FenceResult<Option<std::borrow::Cow<'_, [u8]>>> {
        Ok(None)
    }
    fn new_is_reg(&self, _: &str) -> bool {
        false
    }
    fn new_is_link(&self, _: &str) -> bool {
        false
    }
    fn cand_link(&self, _: &str) -> FenceResult<Option<std::borrow::Cow<'_, [u8]>>> {
        Ok(None)
    }
    fn old_is_reg(&self, _: &str) -> bool {
        false
    }
    fn old_contains(&self, _: &str) -> bool {
        false
    }
    fn bare_cr(&self, _: &str) -> crate::git::raw::BareCr {
        crate::git::raw::BareCr::Unknown
    }
}

#[test]
fn a_file_that_cannot_be_read_is_an_error_and_a_missing_one_is_none() {
    assert_eq!(Mutex::new(Side::Base(&mut Nothing)).read(&["a", "b"]).unwrap(), [None, None]);
    assert!(Mutex::new(Side::Candidate(&mut Nothing)).read(&["a"]).is_err());
}

#[test]
fn an_error_in_a_file_that_no_rule_scans_blocks() {
    let policy = policy("schema = 1\ndetector = \"goodfence/2\"\n");
    let mut after = Scan::empty();
    after.resolution.layer_errors.insert(LayerError {
        path: "vendor/bad.h".into(),
        lang: "cpp".into(),
        rule: "r".into(),
        cause: "invalid-utf8".into(),
        line: None,
        detail: String::new(),
    });
    let out = compare(&policy, &policy, &Scan::empty(), &after, &after, &BTreeSet::new(), DAY).unwrap();
    assert!(!out.ok);
    let found = out.findings.iter().find(|f| f.file == "vendor/bad.h").unwrap();
    assert_eq!((found.rule.as_str(), found.line), ("goodfence-layer-input-integrity", 1));
    assert!(facts::encode_snapshot(&[], &[], &after.resolution, "team", None).is_err(), "facts have no record for this file");
}

/// What a change from `old` to `new` in config.toml says, together with a change of the code.
fn differences(old: &str, new: &str) -> String {
    let with = |text: &str| {
        let mut policy = policy("schema = 1\ndetector = \"goodfence/2\"\n");
        policy.config = toml::from_str(text).unwrap();
        policy
    };
    let changed = BTreeSet::from(["a.py".to_owned()]);
    let out = compare(&with(old), &with(new), &Scan::empty(), &Scan::empty(), &Scan::empty(), &changed, DAY).unwrap();
    format!("{:?} {:?}", out.findings, out.notices)
}

#[test]
fn a_rule_that_takes_fewer_files_is_a_looser_policy() {
    let rule = |extra: &str| format!("{RULE}langs = [\"csharp\"]\n{extra}");
    for role in ["from_role", "to_role"] {
        let (plain, editor, tests) = (rule(""), rule(&format!("{role} = \"editor\"\n")), rule(&format!("{role} = \"tests\"\n")));
        for (old, new) in [(&plain, &editor), (&editor, &tests)] {
            let said = differences(old, new);
            assert!(said.contains("goodfence-policy-mixed") && said.contains(&format!("`r`.{role} changed")), "{said}");
        }
        assert!(!differences(&editor, &plain).contains("goodfence-policy-mixed"));
    }
    let size = |mode: &str| format!("[size]\ncompression = \"{mode}\"\n");
    for (old, new, looser) in [("fail", "warn", true), ("fail", "off", true), ("warn", "off", true), ("off", "warn", false), ("warn", "fail", false)] {
        let said = differences(&size(old), &size(new));
        assert_eq!(said.contains(&format!("config.size.compression changed ({old} -> {new})")), looser, "{said}");
    }
}

#[test]
fn a_second_reader_adds_its_places_to_those_of_the_first() {
    let key = crate::graph::LayerKey {
        rule: "r".into(), lang: "csharp".into(), source: "a.cs".into(), kind: "path".into(), target: "b.cs".into(),
    };
    let found = |line: u32| {
        let site = (line, 0, String::new(), String::new());
        (BTreeMap::from([(key.clone(), BTreeSet::from([site]))]), BTreeMap::from([(key.clone(), format!("line {line}"))]))
    };
    let mut out = Resolution::default();
    out.add_witnesses(found(1));
    out.add_witnesses(found(2));
    assert_eq!((out.layers[&key].len(), out.evidence[&key].as_str()), (2, "line 1"));
}
