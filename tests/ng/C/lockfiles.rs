use super::*;

const BASE: &str = "version=4\n[[package]]\nname='app'\nversion='1.0.0'\n";
const EXTRA: &str = "[[package]]\nname='extra'\nversion='2.0.0'\n";
const PATH: &str = "tools/Cargo.lock";

fn state(options: &str, lock: Option<&str>) -> (Policy, Scan) {
    let config = format!("[lockfiles.cargo]\nenabled=true\npaths=['{PATH}']\n{options}");
    let mut data = Sources::from([
        (FILES[0].into(), config.into_bytes()),
        (FILES[1].into(), b"schema=1\ndetector='goodfence/2'\n".to_vec()),
    ]);
    if let Some(lock) = lock {
        data.insert(PATH.into(), lock.as_bytes().to_vec());
    }
    let p = Policy::load(&data).unwrap();
    let scan = reduce(vec![], &data, &p.config, None).unwrap();
    (p, scan)
}

fn gate(old: &str, new: &str, a: &str, b: &str) -> Outcome {
    let (target, before) = state(old, Some(a));
    let (proposal, after) = state(new, Some(b));
    let mut paths = BTreeSet::from(["README.md".into()]);
    if old != new {
        paths.insert(FILES[0].into());
    }
    if a != b {
        paths.insert(PATH.into());
    }
    compare(&target, &proposal, &before, &after, &after, &paths, DAY).unwrap()
}

fn rules(result: &Outcome) -> Vec<&str> {
    result.findings.iter().map(|f| f.rule.as_str()).collect()
}

#[test]
fn tightening_with_readme_passes_and_loosening_is_mixed() {
    for key in [
        "allow_new_packages",
        "allow_version_change",
        "allow_source_change",
        "allow_checksum_change",
        "allow_dep_edge_add",
    ] {
        let grant = format!("{key}=true");
        let deny = format!("{key}=false");
        let tightened = gate(&grant, &deny, BASE, BASE);
        assert!(tightened.ok, "{tightened:?}");
        assert_eq!(
            tightened.notices,
            [format!("[TIGHTENED] config.lockfiles.cargo.{key} disabled")]
        );
        let loosened = gate(&deny, &grant, BASE, BASE);
        assert_eq!(rules(&loosened), ["goodfence-policy-mixed"]);
        assert_eq!(
            loosened.findings[0].actual,
            format!("config.lockfiles.cargo.{key} enabled")
        );
    }
    let added = format!("{BASE}{EXTRA}");
    let grant = "allow_new_packages=true";
    assert_eq!(
        rules(&gate(grant, "", BASE, &added)),
        ["goodfence-lockfile-package-added"]
    );
    assert_eq!(
        rules(&gate("", grant, BASE, &added)),
        ["goodfence-lockfile-package-added", "goodfence-policy-mixed"]
    );
}

#[test]
fn v3_and_v4_lockfile_permissions_are_independent() {
    let upgraded = BASE.replace("1.0.0", "1.0.1");
    let added = format!("{upgraded}{EXTRA}");
    let version = "allow_version_change=true";
    let packages = "allow_new_packages=true";
    let both = format!("{version}\n{packages}");
    for v in ["version=3", "version=4"] {
        let a = BASE.replace("version=4", v);
        let b = added.replace("version=4", v);
        let denied = gate("", "", &a, &b);
        assert_eq!(
            rules(&denied),
            [
                "goodfence-lockfile-package-added",
                "goodfence-lockfile-version-changed"
            ]
        );
        assert!(
            denied
                .findings
                .iter()
                .all(|f| f.file == PATH && authority::non_waivable(&f.rule))
        );
        assert_eq!(
            rules(&gate(version, version, &a, &b)),
            ["goodfence-lockfile-package-added"]
        );
        assert_eq!(
            rules(&gate(packages, packages, &a, &b)),
            ["goodfence-lockfile-version-changed"]
        );
        assert!(gate(&both, &both, &a, &b).ok);
        assert!(gate("", "", &b, &upgraded).ok);
        assert!(gate("", "", &a, &BASE.replace('\n', "\r\n")).ok);
    }
    let parallel = format!("{BASE}{}", EXTRA.replace("extra", "app"));
    assert_eq!(
        rules(&gate(version, version, BASE, &parallel)),
        ["goodfence-lockfile-package-added"]
    );
    assert_eq!(
        rules(&gate(packages, packages, BASE, &parallel)),
        ["goodfence-lockfile-version-changed"]
    );
}

#[test]
fn cargo_checksum_source_and_dependency_edges_match_python() {
    let locked = format!("{BASE}checksum='{}'\n", "a".repeat(64));
    let changed = locked.replace(&"a".repeat(64), &"b".repeat(64));
    assert_eq!(
        rules(&gate("", "", &locked, &changed)),
        ["goodfence-lockfile-checksum-changed"]
    );
    let allow = "allow_checksum_change=true";
    assert!(gate(allow, allow, &locked, &changed).ok);

    let closed = include_str!("../../../tools/goodfence_oracle/fixtures/cargo_lock/closed/Cargo.lock");
    let revision = include_str!("../../../tools/goodfence_oracle/fixtures/cargo_lock/revision/Cargo.lock");
    let features = include_str!("../../../tools/goodfence_oracle/fixtures/cargo_lock/features/Cargo.lock");
    let deny = gate("", "", closed, revision);
    assert_eq!(rules(&deny), ["goodfence-lockfile-source-changed"]);
    assert_eq!(deny.findings[0].symbol, "shared@1.0.0 (git:5911275f643f)");
    let source = "allow_source_change=true";
    assert!(gate(source, source, closed, revision).ok);
    let packages = "allow_new_packages=true";
    assert_eq!(
        rules(&gate(packages, packages, revision, features)),
        ["goodfence-lockfile-dep-added"; 6]
    );
    let edges = "allow_dep_edge_add=true";
    assert_eq!(
        rules(&gate(edges, edges, revision, features)),
        ["goodfence-lockfile-package-added"; 5]
    );
    let both = format!("{packages}\n{edges}");
    assert!(gate(&both, &both, revision, features).ok);
}

#[test]
fn malformed_missing_and_unsupported_lockfiles_fail_closed() {
    for bad in [
        "version=4\n[[package]".into(),
        "version=4\n[[package]]\nname='app'".into(),
        "version=4\npackage=[{name='app',version='1.0.0'}]".into(),
        BASE.replace("1.0.0", "01.0.0"),
        format!("{BASE}checksum='123'"),
        format!("{BASE}source='invalid'"),
        format!("{BASE}dependencies=['missing']"),
        format!(
            "{BASE}{}",
            EXTRA.replace("extra", "app").replace("2.0.0", "1.0.0")
        ),
    ] {
        assert_eq!(rules(&gate("", "", BASE, &bad)), ["goodfence-lockfile-malformed"]);
        assert_eq!(rules(&gate("", "", &bad, BASE)), ["goodfence-lockfile-malformed"]);
        assert_eq!(
            rules(&gate("", "", &bad, &bad)),
            ["goodfence-lockfile-malformed"; 2]
        );
    }
    assert_eq!(
        rules(&gate("", "", BASE, &BASE.replace("version=4", "version=5"))),
        ["goodfence-lockfile-unsupported-version"]
    );
    let (p, a) = state("", Some(BASE));
    let (_, b) = state("", None);
    let out = compare(&p, &p, &a, &b, &b, &BTreeSet::from([PATH.into()]), DAY).unwrap();
    assert_eq!(rules(&out), ["goodfence-lockfile-missing"]);
}

#[test]
fn ambiguous_replacements_keep_all_required_permissions() {
    let catalog = |versions: &[&str]| {
        let mut text = String::from("version=4\n");
        for version in versions {
            text.push_str(&format!("[[package]]\nname='app'\nversion='{version}'\n"));
        }
        text
    };
    let a = catalog(&["1.0.1", "1.0.2"]);
    let b = catalog(&["1.0.3", "1.0.4"]);
    let out = gate("", "", &a, &b);
    assert_eq!(
        rules(&out),
        [
            "goodfence-lockfile-package-added",
            "goodfence-lockfile-package-added",
            "goodfence-lockfile-version-changed",
        ]
    );
    let c = catalog(&["1.0.1", "2.0.0"]);
    let d = catalog(&["1.0.2", "2.1.0"]);
    assert_eq!(
        rules(&gate("", "", &c, &d)),
        ["goodfence-lockfile-version-changed"; 2]
    );
}
