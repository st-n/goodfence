use goodfence_native::lockfiles::uv::{
    MAX_LOCK_BYTES, MAX_WHEELS_PER_PACKAGE, UvArtifact, UvArtifactChange, UvArtifactKind,
    UvDependency, UvEdgeKind, UvLockError, UvLockGraph, UvPackageKey, UvSource, diff_uv_graphs,
    parse_uv_lock,
};
use std::path::PathBuf;

fn repo_uv_lock_bytes() -> Vec<u8> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let lock_path = manifest_dir
        .parent()
        .expect("workspace root")
        .join("uv.lock");
    std::fs::read(&lock_path).unwrap_or_else(|e| panic!("read {}: {e}", lock_path.display()))
}

fn artifact_lock(fields: &str) -> Result<UvLockGraph, UvLockError> {
    let lock = format!("version = 1\n[[package]]\nname = 'alpha'\nversion = '1'\n{fields}\n");
    parse_uv_lock(lock.as_bytes())
}

#[test]
fn uv_lock_reports_artifact_substitution() {
    let old_hash = format!("sha256:{}", "1".repeat(64));
    let new_hash = format!("sha256:{}", "2".repeat(64));
    let old_url = "https://files.pythonhosted.org/alpha.tar.gz";
    let new_url = "https://evil.example/alpha.tar.gz";
    let lock = |url: &str, hash: &str| {
        artifact_lock(&format!("sdist = {{ url = '{url}', hash = '{hash}' }}")).unwrap()
    };
    let base = lock(old_url, &old_hash);
    let head = lock(new_url, &new_hash);
    let diff = diff_uv_graphs(&base, &head);
    assert!(!diff.is_empty());
    assert_ne!(base, head);
    let expected = |url: &str, hash| UvArtifact {
        kind: UvArtifactKind::Sdist,
        url: Some(url.to_owned()),
        filename: None,
        hash,
        size: None,
        upload_time: None,
    };
    assert_eq!(
        diff.changed_artifacts,
        [UvArtifactChange {
            package: UvPackageKey {
                name: "alpha".to_owned(),
                version: Some("1".to_owned()),
                source: None,
            },
            removed: vec![expected(old_url, old_hash)],
            added: vec![expected(new_url, new_hash)],
        }]
    );
    assert!(diff.changed_packages.is_empty());
}

#[test]
fn uv_lock_detects_single_field_changes_on_both_artifact_kinds() {
    let hash = "a".repeat(64);
    let original = format!("{{ url = 'https://example.org/a', hash = 'sha256:{hash}', size = 1 }}");
    for (prefix, suffix) in [("sdist = ", ""), ("wheels = [", "]")] {
        let lock = |entry: &str| artifact_lock(&format!("{prefix}{entry}{suffix}")).unwrap();
        let base = lock(&original);
        let empty = artifact_lock("").unwrap();
        let additions = diff_uv_graphs(&empty, &base);
        let removals = diff_uv_graphs(&base, &empty);
        assert!(!additions.is_empty() && !removals.is_empty());
        assert_eq!(
            additions.changed_artifacts[0].added,
            base.packages[0].artifacts
        );
        assert_eq!(
            removals.changed_artifacts[0].removed,
            base.packages[0].artifacts
        );
        for changed in [
            original.replace(&hash, &"b".repeat(64)),
            original.replace("example.org", "evil.example"),
            original.replace("size = 1", "size = 2"),
            original.replace("size = 1", "size = 1, upload-time = '2026-12-01T00:00:00Z'"),
            original.replace("size = 1", "size = 1, filename = 'alpha'"),
        ] {
            let head = lock(&changed);
            assert!(
                !diff_uv_graphs(&base, &head).is_empty(),
                "{prefix}{changed}"
            );
            assert_ne!(base, head);
        }
    }
}

#[test]
fn uv_lock_rejects_unknown_and_empty_artifacts() {
    for field in [
        "sdist = { totally = 'unknown' }",
        "wheels = [{ totally = 'unknown' }]",
    ] {
        assert!(matches!(
            artifact_lock(field),
            Err(UvLockError::UnsupportedField { field, .. }) if field == "totally"
        ));
    }
    for field in [
        "sdist = {}",
        "wheels = [{}]",
        "sdist = []",
        "wheels = {}",
        "wheels = [1]",
    ] {
        assert!(matches!(
            artifact_lock(field),
            Err(UvLockError::MalformedField { .. })
        ));
    }
}

#[test]
fn uv_lock_requires_valid_artifact_fields() {
    let digest = "f".repeat(64);
    for hash in [
        String::new(),
        digest.clone(),
        format!("SHA256:{digest}"),
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "g".repeat(64)),
        format!("sha256:{digest}0"),
        format!("sha256:{}", &digest[..63]),
        format!("sha384:{digest}"),
        format!("sha512:{digest}"),
        format!("sha224:{digest}"),
    ] {
        let field = format!("sdist = {{ url = 'https://example.org/a', hash = '{hash}' }}");
        assert!(
            matches!(
                artifact_lock(&field),
                Err(UvLockError::MalformedField { field: "hash", .. })
            ),
            "{hash}"
        );
    }
    let valid_hash = format!("hash = 'sha256:{digest}'");
    let url = "url = 'https://example.org/a'";
    for fields in [
        url.to_owned(),
        valid_hash.clone(),
        format!("{url}, hash = 1"),
        format!("{valid_hash}, url = ''"),
        format!("{valid_hash}, url = 42"),
        format!("{valid_hash}, {url}, filename = ''"),
        format!("{valid_hash}, {url}, filename = false"),
        format!("{valid_hash}, {url}, size = -1"),
        format!("{valid_hash}, {url}, size = '42'"),
        format!("{valid_hash}, {url}, upload-time = 2"),
    ] {
        let field = format!("wheels = [{{ {fields} }}]");
        assert!(
            matches!(
                artifact_lock(&field),
                Err(UvLockError::MalformedField { .. })
            ),
            "{field}"
        );
    }
}

#[test]
fn uv_lock_sorts_wheels_and_preserves_multiplicity_and_kind() {
    let a = format!(
        "{{ filename = 'a.whl', hash = 'sha384:{}' }}",
        "a".repeat(96)
    );
    let b = format!(
        "{{ filename = 'b.whl', hash = 'sha512:{}' }}",
        "b".repeat(128)
    );
    let base = artifact_lock(&format!("wheels = [{a}, {b}]")).unwrap();
    let reordered = artifact_lock(&format!("wheels = [{b}, {a}]")).unwrap();
    assert_eq!(base, reordered);
    assert!(diff_uv_graphs(&base, &reordered).is_empty());

    let extra = artifact_lock(&format!("wheels = [{b}, {a}, {b}]")).unwrap();
    let diff = diff_uv_graphs(&base, &extra);
    let change = &diff.changed_artifacts[0];
    assert!(change.removed.is_empty());
    assert_eq!(change.added.len(), 1);
    assert_eq!(change.added[0].filename.as_deref(), Some("b.whl"));
    assert_eq!(change.added[0].kind, UvArtifactKind::Wheel);

    let moved = artifact_lock(&format!("sdist = {a}\nwheels = [{b}]")).unwrap();
    let diff = diff_uv_graphs(&base, &moved);
    let change = &diff.changed_artifacts[0];
    assert_eq!(change.removed[0].kind, UvArtifactKind::Wheel);
    assert_eq!(change.added[0].kind, UvArtifactKind::Sdist);
}

#[test]
fn uv_lock_bounds_wheel_count() {
    let wheel = format!(
        "{{ filename = 'a.whl', hash = 'sha256:{}' }},",
        "0".repeat(64)
    );
    let wheels = wheel.repeat(MAX_WHEELS_PER_PACKAGE);
    assert!(artifact_lock(&format!("wheels = [{wheels}]")).is_ok());
    assert_eq!(
        artifact_lock(&format!("wheels = [{wheels}{wheel}]")),
        Err(UvLockError::LimitExceeded {
            limit: "wheels-per-package",
            max: MAX_WHEELS_PER_PACKAGE,
        })
    );
}

#[test]
fn uv_lock_parses_repo_lockfile_with_markers_and_dev_deps() {
    let raw = repo_uv_lock_bytes();
    let graph = parse_uv_lock(&raw).expect("repo uv.lock must parse");
    assert_eq!(graph.version, 1);

    let names: Vec<&str> = graph.packages.iter().map(|p| p.name.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted, "packages must be canonically sorted");
    assert!(names.contains(&"colorama"));
    assert!(names.contains(&"goodfence"));
    assert!(names.contains(&"pytest"));
    assert!(names.contains(&"pytest-xdist"));

    let pytest = graph
        .packages
        .iter()
        .find(|p| p.name == "pytest")
        .expect("pytest package");
    assert_eq!(pytest.version.as_deref(), Some("9.2.0"));
    assert_eq!(pytest.artifacts.len(), 2);
    assert_eq!(pytest.artifacts[0].kind, UvArtifactKind::Sdist);
    assert_eq!(pytest.artifacts[0].size, Some(1_797_555));
    assert_eq!(pytest.artifacts[1].kind, UvArtifactKind::Wheel);
    assert_eq!(
        pytest.artifacts[1].upload_time.as_deref(),
        Some("2026-10-27T21:30:19.131Z")
    );
    assert_eq!(
        pytest.source,
        Some(UvSource::Registry {
            url: "https://pypi.org/simple".to_owned()
        })
    );
    let dep_names: Vec<&str> = pytest.dependencies.iter().map(|d| d.name.as_str()).collect();
    let mut sorted_deps = dep_names.clone();
    sorted_deps.sort();
    assert_eq!(dep_names, sorted_deps, "dependencies must be sorted");

    let colorama_dep = pytest
        .dependencies
        .iter()
        .find(|d| d.name == "colorama")
        .expect("colorama edge on pytest");
    assert_eq!(
        colorama_dep.marker.as_deref(),
        Some("sys_platform == 'win32'")
    );

    let goodfence = graph
        .packages
        .iter()
        .find(|p| p.name == "goodfence")
        .expect("goodfence package");
    assert_eq!(
        goodfence.source,
        Some(UvSource::Editable {
            path: ".".to_owned()
        })
    );
    let dev_deps = goodfence
        .dev_dependencies
        .get("dev")
        .expect("dev dependency group");
    let dev_names: Vec<&str> = dev_deps.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(dev_names, vec!["pytest", "pytest-xdist"]);

    let json_a = graph.canonical_json().expect("json a");
    let json_b = parse_uv_lock(&raw)
        .expect("re-parse")
        .canonical_json()
        .expect("json b");
    assert_eq!(json_a, json_b);
    assert!(diff_uv_graphs(&graph, &graph).is_empty());
}

#[test]
fn uv_lock_rejects_empty_oversized_bom_and_invalid_utf8() {
    assert_eq!(parse_uv_lock(b""), Err(UvLockError::EmptyInput));

    let oversized = vec![b' '; MAX_LOCK_BYTES + 1];
    assert_eq!(
        parse_uv_lock(&oversized),
        Err(UvLockError::InputTooLarge {
            len: MAX_LOCK_BYTES + 1,
            max: MAX_LOCK_BYTES,
        })
    );

    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(b"version = 1\n");
    assert_eq!(parse_uv_lock(&bom), Err(UvLockError::Utf8Bom));

    let invalid_utf8 = b"version = 1\n# \xFF\xFE\n";
    assert!(matches!(
        parse_uv_lock(invalid_utf8),
        Err(UvLockError::InvalidUtf8 { valid_up_to: 14 })
    ));
}

#[test]
fn uv_lock_rejects_duplicate_keys_and_duplicate_records() {
    let dup_top = b"version = 1\nversion = 1\n";
    assert!(
        matches!(parse_uv_lock(dup_top), Err(UvLockError::DuplicateKey { .. })),
        "got {:?}",
        parse_uv_lock(dup_top)
    );

    let dup_pkg_field = br#"
version = 1
[[package]]
name = "alpha"
name = "beta"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
"#;
    assert!(matches!(
        parse_uv_lock(dup_pkg_field),
        Err(UvLockError::DuplicateKey { .. })
    ));

    let dup_inline = br#"
version = 1
[[package]]
name = "alpha"
version = "1.0.0"
source = { registry = "https://a.invalid", registry = "https://b.invalid" }
"#;
    assert!(matches!(
        parse_uv_lock(dup_inline),
        Err(UvLockError::DuplicateKey { .. })
    ));

    let dup_dev_group = br#"
version = 1
[[package]]
name = "alpha"
version = "1.0.0"
source = { editable = "." }
[package.dev-dependencies]
dev = []
dev = []
"#;
    assert!(matches!(
        parse_uv_lock(dup_dev_group),
        Err(UvLockError::DuplicateKey { .. })
    ));

    let dup_pkg_entry = br#"
version = 1
[[package]]
name = "alpha"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "alpha"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
"#;
    assert_eq!(
        parse_uv_lock(dup_pkg_entry),
        Err(UvLockError::DuplicatePackage {
            name: "alpha".to_owned(),
            version: Some("1.0.0".to_owned()),
        })
    );

    let dup_dep = br#"
version = 1
[[package]]
name = "alpha"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "colorama", marker = "sys_platform == 'win32'" },
    { name = "colorama", marker = "sys_platform == 'win32'" },
]
"#;
    assert_eq!(
        parse_uv_lock(dup_dep),
        Err(UvLockError::DuplicateDependency {
            package: "alpha".to_owned(),
            dep: "colorama".to_owned(),
        })
    );
}

#[test]
fn uv_lock_rejects_missing_or_unsupported_version_and_unknown_fields() {
    let missing = br#"
[[package]]
name = "alpha"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
"#;
    assert_eq!(parse_uv_lock(missing), Err(UvLockError::MissingVersion));

    for bad_ver in [0, -1, 2, 99] {
        let src = format!("version = {bad_ver}\n");
        assert_eq!(
            parse_uv_lock(src.as_bytes()),
            Err(UvLockError::UnsupportedSchemaVersion { version: bad_ver })
        );
    }

    assert!(matches!(
        parse_uv_lock(b"version = \"1\"\n"),
        Err(UvLockError::MalformedField {
            field: "version",
            ..
        })
    ));

    let bad_top_key = b"version = 1\nunexpected = true\n";
    assert_eq!(
        parse_uv_lock(bad_top_key),
        Err(UvLockError::UnsupportedField {
            scope: "top-level",
            field: "unexpected".to_owned(),
        })
    );

    let marker_typo = br#"
version = 1
[[package]]
name = "pytest"
version = "9.2.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "colorama", mraker = "sys_platform == 'win32'" },
]
"#;
    assert_eq!(
        parse_uv_lock(marker_typo),
        Err(UvLockError::UnsupportedField {
            scope: "dependency",
            field: "mraker".to_owned(),
        })
    );
}

#[test]
fn uv_lock_rejects_malformed_packages() {
    let cases: &[(&str, &[u8])] = &[
        ("non-array package", b"version = 1\npackage = \"oops\"\n"),
        ("non-table package element", b"version = 1\npackage = [123]\n"),
        (
            "missing name",
            b"version = 1\n[[package]]\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        ),
        (
            "empty name",
            b"version = 1\n[[package]]\nname = \"\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        ),
        (
            "whitespace in name",
            b"version = 1\n[[package]]\nname = \"bad name\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        ),
        (
            "missing version on registry package",
            b"version = 1\n[[package]]\nname = \"alpha\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        ),
        (
            "missing version without source",
            b"version = 1\n[[package]]\nname = \"alpha\"\n",
        ),
        (
            "empty source table",
            b"version = 1\n[[package]]\nname = \"alpha\"\nversion = \"1.0.0\"\nsource = {}\n",
        ),
        (
            "multi-key source table",
            b"version = 1\n[[package]]\nname = \"alpha\"\nversion = \"1.0.0\"\nsource = { registry = \"a\", editable = \".\" }\n",
        ),
        (
            "unknown source key",
            b"version = 1\n[[package]]\nname = \"alpha\"\nversion = \"1.0.0\"\nsource = { custom = \"x\" }\n",
        ),
        (
            "whitespace-only marker",
            b"version = 1\n[[package]]\nname = \"alpha\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\ndependencies = [{ name = \"beta\", marker = \"   \" }]\n",
        ),
        (
            "non-array dependencies",
            b"version = 1\n[[package]]\nname = \"alpha\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\ndependencies = \"beta\"\n",
        ),
    ];

    for (label, input) in cases {
        let res = parse_uv_lock(input);
        assert!(
            matches!(
                res,
                Err(UvLockError::MalformedPackage { .. } | UvLockError::MalformedField { .. })
            ),
            "case `{label}` expected malformed error, got {res:?}"
        );
    }
}

#[test]
fn uv_lock_classifies_rejected_toml_syntax() {
    let broken_inputs: &[(&str, &[u8])] = &[
        ("incomplete assignment", b"version = \n"),
        ("unclosed array", b"version = 1\npackage = [\n"),
        ("unclosed inline table", b"version = 1\n[[package]]\nsource = { registry = \"x\"\n"),
        ("bad escape sequence", b"version = 1\n[[package]]\nname = \"a\\qb\"\n"),
        ("malformed header", b"version = 1\n[[package]\nname = \"a\"\n"),
        ("invalid bare key", b"version = 1\nbad$key = 1\n"),
        ("incomplete hex escape", b"version = 1\n[[package]]\nname = \"\\x4\"\n"),
    ];

    for (label, input) in broken_inputs {
        let res = parse_uv_lock(input);
        assert!(
            matches!(res, Err(UvLockError::UnsupportedTomlSyntax { .. })),
            "case `{label}` expected UnsupportedTomlSyntax, got {res:?}"
        );
    }
}

#[test]
fn uv_lock_accepts_virtual_package_and_multiple_source_kinds() {
    let src = br#"
version = 1
requires-python = ">=3.11"

[[package]]
name = "workspace-root"
source = { virtual = "." }
dependencies = [
    { name = "lib-git", marker = "python_version >= '3.12'" },
    { name = "lib-dir" },
]

[package.optional-dependencies]
extra = [
    { name = "lib-url", extra = ["fast", "async"] },
]

[[package]]
name = "lib-git"
version = "0.2.0"
source = { git = "https://example.invalid/repo.git#0123456789abcdef" }

[[package]]
name = "lib-dir"
version = "0.1.0"
source = { directory = "libs/dir" }

[[package]]
name = "lib-url"
version = "0.3.0"
source = { url = "https://example.invalid/lib_url-0.3.0.whl" }
"#;
    let graph = parse_uv_lock(src).expect("valid multi-source graph");
    assert_eq!(graph.packages.len(), 4);

    let root = graph
        .packages
        .iter()
        .find(|p| p.name == "workspace-root")
        .expect("workspace-root");
    assert_eq!(root.version, None);
    assert_eq!(
        root.source,
        Some(UvSource::Virtual {
            path: ".".to_owned()
        })
    );
    let opt = root
        .optional_dependencies
        .get("extra")
        .expect("optional extra group");
    assert_eq!(opt[0].extra, vec!["async".to_owned(), "fast".to_owned()]);
}

#[test]
fn uv_lock_diff_detects_add_remove_bump_marker_change_and_ambiguity() {
    let base = parse_uv_lock(
        br#"
version = 1
[[package]]
name = "alpha"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "colorama", marker = "sys_platform == 'win32'" },
]

[[package]]
name = "beta"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "old-only"
version = "0.1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "forked"
version = "1.0.0"
source = { registry = "https://a.invalid" }

[[package]]
name = "forked"
version = "1.1.0"
source = { registry = "https://b.invalid" }
"#,
    )
    .expect("base");

    let head = parse_uv_lock(
        br#"
version = 1
[[package]]
name = "alpha"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "colorama", marker = "sys_platform == 'linux'" },
]

[[package]]
name = "beta"
version = "2.1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "new-only"
version = "0.2.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "forked"
version = "2.0.0"
source = { registry = "https://a.invalid" }

[[package]]
name = "forked"
version = "2.1.0"
source = { registry = "https://b.invalid" }
"#,
    )
    .expect("head");

    let diff = diff_uv_graphs(&base, &head);
    assert!(!diff.is_empty());

    assert_eq!(diff.changed_packages.len(), 1);
    assert_eq!(diff.changed_packages[0].name, "beta");
    assert_eq!(diff.changed_packages[0].from.version.as_deref(), Some("2.0.0"));
    assert_eq!(diff.changed_packages[0].to.version.as_deref(), Some("2.1.0"));

    // Singleton removed/added + ambiguous 2->2 `forked` left unpaired (fail closed).
    assert_eq!(
        diff.removed_packages,
        vec![
            UvPackageKey {
                name: "forked".to_owned(),
                version: Some("1.0.0".to_owned()),
                source: Some(UvSource::Registry {
                    url: "https://a.invalid".to_owned()
                }),
            },
            UvPackageKey {
                name: "forked".to_owned(),
                version: Some("1.1.0".to_owned()),
                source: Some(UvSource::Registry {
                    url: "https://b.invalid".to_owned()
                }),
            },
            UvPackageKey {
                name: "old-only".to_owned(),
                version: Some("0.1.0".to_owned()),
                source: Some(UvSource::Registry {
                    url: "https://pypi.org/simple".to_owned()
                }),
            },
        ]
    );
    assert_eq!(
        diff.added_packages,
        vec![
            UvPackageKey {
                name: "forked".to_owned(),
                version: Some("2.0.0".to_owned()),
                source: Some(UvSource::Registry {
                    url: "https://a.invalid".to_owned()
                }),
            },
            UvPackageKey {
                name: "forked".to_owned(),
                version: Some("2.1.0".to_owned()),
                source: Some(UvSource::Registry {
                    url: "https://b.invalid".to_owned()
                }),
            },
            UvPackageKey {
                name: "new-only".to_owned(),
                version: Some("0.2.0".to_owned()),
                source: Some(UvSource::Registry {
                    url: "https://pypi.org/simple".to_owned()
                }),
            },
        ]
    );

    assert_eq!(diff.removed_edges.len(), 1);
    assert_eq!(diff.removed_edges[0].kind, UvEdgeKind::Runtime);
    assert_eq!(
        diff.removed_edges[0].dependency,
        UvDependency {
            name: "colorama".to_owned(),
            version: None,
            source: None,
            marker: Some("sys_platform == 'win32'".to_owned()),
            extra: Vec::new(),
            group: None,
        }
    );
    assert_eq!(diff.added_edges.len(), 1);
    assert_eq!(
        diff.added_edges[0].dependency.marker.as_deref(),
        Some("sys_platform == 'linux'")
    );

    // Deterministic serialization bytes.
    assert_eq!(
        diff.canonical_json().expect("diff json 1"),
        diff_uv_graphs(&base, &head)
            .canonical_json()
            .expect("diff json 2")
    );
}

#[test]
fn uv_lock_inert_comments_whitespace_and_reordering_are_identical() {
    let a = br#"version = 1
[[package]]
name = "colorama"
version = "0.4.6"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "9.2.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "colorama", marker = "sys_platform == 'win32'" },
    { name = "pluggy" },
]
"#;

    let b = b"# header comment\r\n\r\nversion = 1   # schema\r\n\r\n[[package]]\r\nname = \"pytest\"\r\nversion = \"9.2.0\"\r\nsource = { registry = \"https://pypi.org/simple\" }\r\ndependencies = [\r\n  # reversed order + comments\r\n  { name = \"pluggy\" },\r\n  { marker = \"sys_platform == 'win32'\", name = \"colorama\" },\r\n]\r\n\r\n[[package]]\r\nname = \"colorama\"\r\nversion = \"0.4.6\"\r\nsource = { registry = \"https://pypi.org/simple\" }\r\n";

    let ga = parse_uv_lock(a).expect("parse a");
    let gb = parse_uv_lock(b).expect("parse b");
    assert_eq!(ga, gb);
    assert_eq!(
        ga.canonical_json().expect("json a"),
        gb.canonical_json().expect("json b")
    );
    assert!(diff_uv_graphs(&ga, &gb).is_empty());
}
