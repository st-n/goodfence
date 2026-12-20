#![forbid(unsafe_code)]
//! Bounded, fail-closed `uv.lock` v1 reader and deterministic graph diff.
//!
//! Uses only crates already present in `rust/Cargo.toml`.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use toml::Value;

/// Maximum accepted raw `uv.lock` size in bytes (4 MiB).
pub const MAX_LOCK_BYTES: usize = 4 << 20;
/// Maximum number of `[[package]]` entries accepted per lockfile.
pub const MAX_PACKAGES: usize = 16_384;
/// Maximum number of dependencies accepted inside a single list.
pub const MAX_DEPS_PER_LIST: usize = 4_096;
/// Maximum number of wheel records accepted for one package.
pub const MAX_WHEELS_PER_PACKAGE: usize = 4_096;
/// Maximum total dependency edges accepted per lockfile.
pub const MAX_TOTAL_EDGES: usize = 131_072;
/// Maximum accepted length in bytes for string fields (names, versions, markers, sources).
pub const MAX_FIELD_BYTES: usize = 8_192;

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];
const SUPPORTED_SCHEMA_VERSION: i64 = 1;

const TOP_LEVEL_KEYS: &[&str] = &["version", "revision", "requires-python", "package"];
const PACKAGE_KEYS: &[&str] = &[
    "name",
    "version",
    "source",
    "dependencies",
    "dev-dependencies",
    "optional-dependencies",
    "sdist",
    "wheels",
    "metadata",
    "resolution-markers",
];
const DEPENDENCY_KEYS: &[&str] = &["name", "version", "source", "marker", "extra", "group"];
const ARTIFACT_KEYS: &[&str] = &["url", "hash", "size", "upload-time", "filename"];
const SOURCE_KEYS: &[&str] = &[
    "registry",
    "editable",
    "virtual",
    "directory",
    "path",
    "url",
    "git",
];

/// Typed fail-closed error returned by [`parse_uv_lock`] and serialization helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UvLockError {
    EmptyInput,
    InputTooLarge { len: usize, max: usize },
    Utf8Bom,
    InvalidUtf8 { valid_up_to: usize },
    DuplicateKey { message: String },
    UnsupportedTomlSyntax { message: String },
    MissingVersion,
    UnsupportedSchemaVersion { version: i64 },
    UnsupportedField { scope: &'static str, field: String },
    MalformedField { field: &'static str, reason: &'static str },
    MalformedPackage { index: usize, reason: String },
    DuplicatePackage { name: String, version: Option<String> },
    DuplicateDependency { package: String, dep: String },
    LimitExceeded { limit: &'static str, max: usize },
    Serialization { message: String },
}

impl fmt::Display for UvLockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "uv.lock input is empty"),
            Self::InputTooLarge { len, max } => {
                write!(f, "uv.lock input too large: {len} bytes exceeds {max}")
            }
            Self::Utf8Bom => write!(f, "uv.lock starts with a disallowed UTF-8 BOM"),
            Self::InvalidUtf8 { valid_up_to } => {
                write!(f, "uv.lock is not valid UTF-8 (valid up to byte {valid_up_to})")
            }
            Self::DuplicateKey { message } => write!(f, "duplicate TOML key in uv.lock: {message}"),
            Self::UnsupportedTomlSyntax { message } => {
                write!(f, "unsupported or invalid TOML syntax in uv.lock: {message}")
            }
            Self::MissingVersion => write!(f, "uv.lock is missing required top-level `version`"),
            Self::UnsupportedSchemaVersion { version } => {
                write!(f, "unsupported uv.lock schema version: {version}")
            }
            Self::UnsupportedField { scope, field } => {
                write!(f, "unsupported field `{field}` in {scope}")
            }
            Self::MalformedField { field, reason } => {
                write!(f, "malformed field `{field}`: {reason}")
            }
            Self::MalformedPackage { index, reason } => {
                write!(f, "malformed [[package]] entry at index {index}: {reason}")
            }
            Self::DuplicatePackage { name, version } => {
                let ver = version.as_deref().unwrap_or("<none>");
                write!(f, "duplicate [[package]] entry: {name}@{ver}")
            }
            Self::DuplicateDependency { package, dep } => {
                write!(f, "duplicate dependency `{dep}` in package `{package}`")
            }
            Self::LimitExceeded { limit, max } => {
                write!(f, "uv.lock exceeded `{limit}` bound of {max}")
            }
            Self::Serialization { message } => {
                write!(f, "failed to serialize canonical uv.lock data: {message}")
            }
        }
    }
}

impl std::error::Error for UvLockError {}

/// Canonical package source extracted from a `uv.lock` `source` inline table.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum UvSource {
    Registry { url: String },
    Editable { path: String },
    Virtual { path: String },
    Directory { path: String },
    Path { path: String },
    Url { url: String },
    Git { url: String },
}

/// Canonical identity of a locked package (`name`, optional `version`, optional `source`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct UvPackageKey {
    pub name: String,
    pub version: Option<String>,
    pub source: Option<UvSource>,
}

/// Canonical dependency edge entry preserving environment markers and optional metadata.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct UvDependency {
    pub name: String,
    pub version: Option<String>,
    pub source: Option<UvSource>,
    pub marker: Option<String>,
    pub extra: Vec<String>,
    pub group: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UvArtifactKind {
    Sdist,
    Wheel,
}

/// A hash-pinned distribution located by URL, filename, or both.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct UvArtifact {
    pub kind: UvArtifactKind,
    pub url: Option<String>,
    pub filename: Option<String>,
    pub hash: String,
    pub size: Option<u64>,
    pub upload_time: Option<String>,
}

/// Canonical locked package record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UvPackage {
    pub name: String,
    pub version: Option<String>,
    pub source: Option<UvSource>,
    pub artifacts: Vec<UvArtifact>,
    pub dependencies: Vec<UvDependency>,
    pub dev_dependencies: BTreeMap<String, Vec<UvDependency>>,
    pub optional_dependencies: BTreeMap<String, Vec<UvDependency>>,
}

impl UvPackage {
    /// Return this package's canonical sorting and diff identity key.
    pub fn key(&self) -> UvPackageKey {
        UvPackageKey {
            name: self.name.clone(),
            version: self.version.clone(),
            source: self.source.clone(),
        }
    }
}

/// Canonical sorted dependency graph extracted from a `uv.lock` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UvLockGraph {
    pub version: i64,
    pub packages: Vec<UvPackage>,
}

impl UvLockGraph {
    /// Serialize the canonical graph to deterministic JSON bytes.
    pub fn canonical_json(&self) -> Result<Vec<u8>, UvLockError> {
        serde_json::to_vec(self).map_err(|e| UvLockError::Serialization {
            message: e.to_string(),
        })
    }
}

/// Dependency table category on a `uv.lock` package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UvEdgeKind {
    Runtime,
    Dev,
    Optional,
}

/// Directed, marker-scoped dependency edge from a locked package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct UvEdge {
    pub from: UvPackageKey,
    pub kind: UvEdgeKind,
    pub group: Option<String>,
    pub dependency: UvDependency,
}

/// Unambiguous singleton replacement of a package with the same `name`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct UvPackageChange {
    pub name: String,
    pub from: UvPackageKey,
    pub to: UvPackageKey,
}

/// A substitution removes the old record and adds the new one. Neither a URL
/// nor a hash is a stable identity for pairing wheels across lockfiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UvArtifactChange {
    pub package: UvPackageKey,
    pub removed: Vec<UvArtifact>,
    pub added: Vec<UvArtifact>,
}

/// Deterministic structural diff between two canonical [`UvLockGraph`] values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UvLockDiff {
    pub added_packages: Vec<UvPackageKey>,
    pub removed_packages: Vec<UvPackageKey>,
    pub changed_packages: Vec<UvPackageChange>,
    pub changed_artifacts: Vec<UvArtifactChange>,
    pub added_edges: Vec<UvEdge>,
    pub removed_edges: Vec<UvEdge>,
}

impl UvLockDiff {
    /// Return `true` when the two lock graphs are canonically identical.
    pub fn is_empty(&self) -> bool {
        self.added_packages.is_empty()
            && self.removed_packages.is_empty()
            && self.changed_packages.is_empty()
            && self.changed_artifacts.is_empty()
            && self.added_edges.is_empty()
            && self.removed_edges.is_empty()
    }

    /// Serialize the diff to deterministic JSON bytes.
    pub fn canonical_json(&self) -> Result<Vec<u8>, UvLockError> {
        serde_json::to_vec(self).map_err(|e| UvLockError::Serialization {
            message: e.to_string(),
        })
    }
}

fn check_allowed_keys(
    table: &toml::Table,
    allowed: &[&str],
    scope: &'static str,
) -> Result<(), UvLockError> {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(UvLockError::UnsupportedField {
                scope,
                field: key.clone(),
            });
        }
    }
    Ok(())
}

fn check_string_field(value: &str, field: &'static str, allow_spaces: bool) -> Result<String, UvLockError> {
    if value.is_empty() {
        return Err(UvLockError::MalformedField {
            field,
            reason: "must not be empty",
        });
    }
    if value.len() > MAX_FIELD_BYTES {
        return Err(UvLockError::LimitExceeded {
            limit: field,
            max: MAX_FIELD_BYTES,
        });
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(UvLockError::MalformedField {
            field,
            reason: "must not contain control characters",
        });
    }
    if !allow_spaces && value.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(UvLockError::MalformedField {
            field,
            reason: "must not contain whitespace",
        });
    }
    Ok(value.to_owned())
}

fn parse_source(value: &Value, index: usize) -> Result<UvSource, UvLockError> {
    let table = value.as_table().ok_or_else(|| UvLockError::MalformedPackage {
        index,
        reason: "`source` must be a table".to_owned(),
    })?;
    if table.len() != 1 {
        return Err(UvLockError::MalformedPackage {
            index,
            reason: format!("`source` must contain exactly 1 key, found {}", table.len()),
        });
    }
    let (key, val) = table.iter().next().ok_or_else(|| UvLockError::MalformedPackage {
        index,
        reason: "`source` must not be empty".to_owned(),
    })?;
    if !SOURCE_KEYS.contains(&key.as_str()) {
        return Err(UvLockError::MalformedPackage {
            index,
            reason: format!("unsupported `source` key `{key}`"),
        });
    }
    let raw = val.as_str().ok_or_else(|| UvLockError::MalformedPackage {
        index,
        reason: format!("`source.{key}` must be a string"),
    })?;
    let clean = check_string_field(raw, "source", true).map_err(|e| match e {
        UvLockError::LimitExceeded { .. } => e,
        _ => UvLockError::MalformedPackage {
            index,
            reason: format!("invalid `source.{key}` value: {e}"),
        },
    })?;
    match key.as_str() {
        "registry" => Ok(UvSource::Registry { url: clean }),
        "editable" => Ok(UvSource::Editable { path: clean }),
        "virtual" => Ok(UvSource::Virtual { path: clean }),
        "directory" => Ok(UvSource::Directory { path: clean }),
        "path" => Ok(UvSource::Path { path: clean }),
        "url" => Ok(UvSource::Url { url: clean }),
        "git" => Ok(UvSource::Git { url: clean }),
        _ => Err(UvLockError::MalformedPackage {
            index,
            reason: format!("unsupported `source` key `{key}`"),
        }),
    }
}

fn parse_dependency(
    value: &Value,
    pkg_index: usize,
    pkg_name: &str,
) -> Result<UvDependency, UvLockError> {
    let table = value.as_table().ok_or_else(|| UvLockError::MalformedPackage {
        index: pkg_index,
        reason: "dependency entry must be a table".to_owned(),
    })?;
    check_allowed_keys(table, DEPENDENCY_KEYS, "dependency")?;

    let name_raw = table
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| UvLockError::MalformedPackage {
            index: pkg_index,
            reason: format!("dependency in `{pkg_name}` is missing string `name`"),
        })?;
    let name = check_string_field(name_raw, "dependency.name", false)?;

    let version = match table.get("version") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| UvLockError::MalformedPackage {
                index: pkg_index,
                reason: format!("dependency `{name}` `version` must be a string"),
            })?;
            Some(check_string_field(s, "dependency.version", false)?)
        }
    };

    let source = match table.get("source") {
        None => None,
        Some(v) => Some(parse_source(v, pkg_index)?),
    };

    let marker = match table.get("marker") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| UvLockError::MalformedPackage {
                index: pkg_index,
                reason: format!("dependency `{name}` `marker` must be a string"),
            })?;
            let clean = check_string_field(s, "dependency.marker", true)?;
            if clean.trim().is_empty() {
                return Err(UvLockError::MalformedPackage {
                    index: pkg_index,
                    reason: format!("dependency `{name}` `marker` must not be whitespace-only"),
                });
            }
            Some(clean)
        }
    };

    let mut extra = Vec::new();
    if let Some(extra_val) = table.get("extra") {
        let arr = extra_val.as_array().ok_or_else(|| UvLockError::MalformedPackage {
            index: pkg_index,
            reason: format!("dependency `{name}` `extra` must be an array of strings"),
        })?;
        for item in arr {
            let s = item.as_str().ok_or_else(|| UvLockError::MalformedPackage {
                index: pkg_index,
                reason: format!("dependency `{name}` `extra` item must be a string"),
            })?;
            extra.push(check_string_field(s, "dependency.extra", false)?);
        }
        extra.sort();
        extra.dedup();
    }

    let group = match table.get("group") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| UvLockError::MalformedPackage {
                index: pkg_index,
                reason: format!("dependency `{name}` `group` must be a string"),
            })?;
            Some(check_string_field(s, "dependency.group", false)?)
        }
    };

    Ok(UvDependency {
        name,
        version,
        source,
        marker,
        extra,
        group,
    })
}

fn parse_dependency_list(
    value: &Value,
    pkg_index: usize,
    pkg_name: &str,
    field: &'static str,
    edge_count: &mut usize,
) -> Result<Vec<UvDependency>, UvLockError> {
    let arr = value.as_array().ok_or_else(|| UvLockError::MalformedPackage {
        index: pkg_index,
        reason: format!("`{field}` must be an array of tables"),
    })?;
    if arr.len() > MAX_DEPS_PER_LIST {
        return Err(UvLockError::LimitExceeded {
            limit: "dependencies-per-list",
            max: MAX_DEPS_PER_LIST,
        });
    }
    let mut seen = BTreeSet::new();
    for item in arr {
        *edge_count += 1;
        if *edge_count > MAX_TOTAL_EDGES {
            return Err(UvLockError::LimitExceeded {
                limit: "total-edges",
                max: MAX_TOTAL_EDGES,
            });
        }
        let dep = parse_dependency(item, pkg_index, pkg_name)?;
        if !seen.insert(dep.clone()) {
            return Err(UvLockError::DuplicateDependency {
                package: pkg_name.to_owned(),
                dep: dep.name,
            });
        }
    }
    Ok(seen.into_iter().collect())
}

fn parse_grouped_dependencies(
    value: &Value,
    pkg_index: usize,
    pkg_name: &str,
    field: &'static str,
    edge_count: &mut usize,
) -> Result<BTreeMap<String, Vec<UvDependency>>, UvLockError> {
    let table = value.as_table().ok_or_else(|| UvLockError::MalformedPackage {
        index: pkg_index,
        reason: format!("`{field}` must be a table of dependency lists"),
    })?;
    let mut groups = BTreeMap::new();
    for (group_name, list_val) in table {
        let key = check_string_field(group_name, field, false)?;
        let deps = parse_dependency_list(list_val, pkg_index, pkg_name, field, edge_count)?;
        groups.insert(key, deps);
    }
    Ok(groups)
}

fn parse_artifact(value: &Value, kind: UvArtifactKind) -> Result<UvArtifact, UvLockError> {
    let field = match kind {
        UvArtifactKind::Sdist => "sdist",
        UvArtifactKind::Wheel => "wheels",
    };
    let table = value.as_table().ok_or(UvLockError::MalformedField {
        field,
        reason: "artifact must be a table",
    })?;
    check_allowed_keys(table, ARTIFACT_KEYS, field)?;
    let string = |key: &'static str| {
        table
            .get(key)
            .map(|value| {
                let raw = value.as_str().ok_or(UvLockError::MalformedField {
                    field: key,
                    reason: "must be a string",
                })?;
                check_string_field(raw, key, false)
            })
            .transpose()
    };
    let url = string("url")?;
    let filename = string("filename")?;
    if url.is_none() && filename.is_none() {
        return Err(UvLockError::MalformedField {
            field,
            reason: "artifact requires a url or filename",
        });
    }
    let hash = string("hash")?.ok_or(UvLockError::MalformedField {
        field: "hash",
        reason: "artifact requires a hash",
    })?;
    let valid = hash.split_once(':').is_some_and(|(algorithm, digest)| {
        matches!(
            (algorithm, digest.len()),
            ("sha256", 64) | ("sha384", 96) | ("sha512", 128)
        ) && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if !valid {
        return Err(UvLockError::MalformedField {
            field: "hash",
            reason: "expected sha256, sha384 or sha512 with a full lowercase hex digest",
        });
    }
    let size = match table.get("size") {
        None => None,
        Some(value) => Some(
            value
                .as_integer()
                .and_then(|n| u64::try_from(n).ok())
                .ok_or(UvLockError::MalformedField {
                    field: "size",
                    reason: "must be a non-negative integer",
                })?,
        ),
    };
    Ok(UvArtifact {
        kind,
        url,
        filename,
        hash,
        size,
        upload_time: string("upload-time")?,
    })
}

fn parse_artifacts(table: &toml::Table) -> Result<Vec<UvArtifact>, UvLockError> {
    let mut artifacts = Vec::new();
    if let Some(sdist) = table.get("sdist") {
        artifacts.push(parse_artifact(sdist, UvArtifactKind::Sdist)?);
    }
    if let Some(wheels) = table.get("wheels") {
        let wheels = wheels.as_array().ok_or(UvLockError::MalformedField {
            field: "wheels",
            reason: "must be an array of tables",
        })?;
        if wheels.len() > MAX_WHEELS_PER_PACKAGE {
            return Err(UvLockError::LimitExceeded {
                limit: "wheels-per-package",
                max: MAX_WHEELS_PER_PACKAGE,
            });
        }
        for wheel in wheels {
            artifacts.push(parse_artifact(wheel, UvArtifactKind::Wheel)?);
        }
        artifacts.sort_unstable();
    }
    Ok(artifacts)
}

fn parse_package(
    value: &Value,
    index: usize,
    edge_count: &mut usize,
) -> Result<UvPackage, UvLockError> {
    let table = value.as_table().ok_or_else(|| UvLockError::MalformedPackage {
        index,
        reason: "entry must be a table".to_owned(),
    })?;
    check_allowed_keys(table, PACKAGE_KEYS, "package")?;

    let name_raw = table
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| UvLockError::MalformedPackage {
            index,
            reason: "missing string `name`".to_owned(),
        })?;
    let name = check_string_field(name_raw, "package.name", false).map_err(|e| match e {
        UvLockError::LimitExceeded { .. } => e,
        _ => UvLockError::MalformedPackage {
            index,
            reason: format!("invalid `name`: {e}"),
        },
    })?;

    let source = match table.get("source") {
        None => None,
        Some(v) => Some(parse_source(v, index)?),
    };

    let version = match table.get("version") {
        None => {
            if !matches!(source, Some(UvSource::Virtual { .. })) {
                return Err(UvLockError::MalformedPackage {
                    index,
                    reason: format!("package `{name}` is missing `version`"),
                });
            }
            None
        }
        Some(v) => {
            let s = v.as_str().ok_or_else(|| UvLockError::MalformedPackage {
                index,
                reason: "`version` must be a string".to_owned(),
            })?;
            Some(check_string_field(s, "package.version", false).map_err(|e| match e {
                UvLockError::LimitExceeded { .. } => e,
                _ => UvLockError::MalformedPackage {
                    index,
                    reason: format!("invalid `version`: {e}"),
                },
            })?)
        }
    };

    let artifacts = parse_artifacts(table)?;
    if let Some(meta) = table.get("metadata")
        && !meta.is_table()
    {
        return Err(UvLockError::MalformedPackage {
            index,
            reason: "`metadata` must be a table".to_owned(),
        });
    }
    if let Some(markers) = table.get("resolution-markers")
        && !markers.as_array().is_some_and(|arr| arr.iter().all(Value::is_str))
    {
        return Err(UvLockError::MalformedPackage {
            index,
            reason: "`resolution-markers` must be an array of strings".to_owned(),
        });
    }

    let dependencies = match table.get("dependencies") {
        None => Vec::new(),
        Some(v) => parse_dependency_list(v, index, &name, "dependencies", edge_count)?,
    };
    let dev_dependencies = match table.get("dev-dependencies") {
        None => BTreeMap::new(),
        Some(v) => parse_grouped_dependencies(v, index, &name, "dev-dependencies", edge_count)?,
    };
    let optional_dependencies = match table.get("optional-dependencies") {
        None => BTreeMap::new(),
        Some(v) => parse_grouped_dependencies(v, index, &name, "optional-dependencies", edge_count)?,
    };

    Ok(UvPackage {
        name,
        version,
        source,
        artifacts,
        dependencies,
        dev_dependencies,
        optional_dependencies,
    })
}

fn classify_toml_error(err: toml::de::Error) -> UvLockError {
    let message = err.message().to_owned();
    if message.to_ascii_lowercase().contains("duplicate key") {
        UvLockError::DuplicateKey { message }
    } else {
        UvLockError::UnsupportedTomlSyntax { message }
    }
}

/// Parse raw `uv.lock` bytes into a canonical sorted [`UvLockGraph`].
///
/// Fails closed with a typed [`UvLockError`] on empty/oversized input, UTF-8 BOM,
/// invalid UTF-8, duplicate keys, rejected TOML syntax, missing/unsupported schema
/// versions, unknown schema fields, or malformed `[[package]]` entries.
pub fn parse_uv_lock(raw: &[u8]) -> Result<UvLockGraph, UvLockError> {
    if raw.is_empty() {
        return Err(UvLockError::EmptyInput);
    }
    if raw.len() > MAX_LOCK_BYTES {
        return Err(UvLockError::InputTooLarge {
            len: raw.len(),
            max: MAX_LOCK_BYTES,
        });
    }
    if raw.starts_with(UTF8_BOM) {
        return Err(UvLockError::Utf8Bom);
    }
    let text = std::str::from_utf8(raw).map_err(|e| UvLockError::InvalidUtf8 {
        valid_up_to: e.valid_up_to(),
    })?;

    let doc: toml::Table = toml::from_str(text).map_err(classify_toml_error)?;
    check_allowed_keys(&doc, TOP_LEVEL_KEYS, "top-level")?;

    let version = match doc.get("version") {
        None => return Err(UvLockError::MissingVersion),
        Some(v) => v.as_integer().ok_or(UvLockError::MalformedField {
            field: "version",
            reason: "must be an integer",
        })?,
    };
    if version != SUPPORTED_SCHEMA_VERSION {
        return Err(UvLockError::UnsupportedSchemaVersion { version });
    }

    if let Some(rev) = doc.get("revision")
        && !rev.as_integer().is_some_and(|n| n >= 0)
    {
        return Err(UvLockError::MalformedField {
            field: "revision",
            reason: "must be a non-negative integer",
        });
    }
    if let Some(req_py) = doc.get("requires-python") {
        let s = req_py.as_str().ok_or(UvLockError::MalformedField {
            field: "requires-python",
            reason: "must be a string",
        })?;
        check_string_field(s, "requires-python", true)?;
    }

    let mut by_key: BTreeMap<UvPackageKey, UvPackage> = BTreeMap::new();
    let mut edge_count = 0usize;
    if let Some(pkg_val) = doc.get("package") {
        let arr = pkg_val.as_array().ok_or(UvLockError::MalformedField {
            field: "package",
            reason: "must be an array of tables",
        })?;
        if arr.len() > MAX_PACKAGES {
            return Err(UvLockError::LimitExceeded {
                limit: "packages",
                max: MAX_PACKAGES,
            });
        }
        for (index, item) in arr.iter().enumerate() {
            let pkg = parse_package(item, index, &mut edge_count)?;
            let key = pkg.key();
            if by_key.contains_key(&key) {
                return Err(UvLockError::DuplicatePackage {
                    name: key.name,
                    version: key.version,
                });
            }
            by_key.insert(key, pkg);
        }
    }

    Ok(UvLockGraph {
        version,
        packages: by_key.into_values().collect(),
    })
}

fn collect_edges(graph: &UvLockGraph) -> BTreeSet<UvEdge> {
    let mut edges = BTreeSet::new();
    for pkg in &graph.packages {
        let from = pkg.key();
        for dep in &pkg.dependencies {
            edges.insert(UvEdge {
                from: from.clone(),
                kind: UvEdgeKind::Runtime,
                group: None,
                dependency: dep.clone(),
            });
        }
        for (group, deps) in &pkg.dev_dependencies {
            for dep in deps {
                edges.insert(UvEdge {
                    from: from.clone(),
                    kind: UvEdgeKind::Dev,
                    group: Some(group.clone()),
                    dependency: dep.clone(),
                });
            }
        }
        for (group, deps) in &pkg.optional_dependencies {
            for dep in deps {
                edges.insert(UvEdge {
                    from: from.clone(),
                    kind: UvEdgeKind::Optional,
                    group: Some(group.clone()),
                    dependency: dep.clone(),
                });
            }
        }
    }
    edges
}

// Both lists are sorted. Match each occurrence once so duplicate wheels count.
fn artifact_difference(left: &[UvArtifact], mut right: &[UvArtifact]) -> Vec<UvArtifact> {
    let mut difference = Vec::new();
    for artifact in left {
        while right.first().is_some_and(|other| other < artifact) {
            right = &right[1..];
        }
        if right.first() == Some(artifact) {
            right = &right[1..];
        } else {
            difference.push(artifact.clone());
        }
    }
    difference
}

/// Compute a deterministic structural diff between two canonical [`UvLockGraph`] values.
///
/// Singleton removed/added entries sharing the same package `name` are paired in
/// `changed_packages`; multi-entry ambiguous changes remain in `removed_packages`
/// and `added_packages`. All marker-scoped dependency edge additions and removals
/// are preserved verbatim in sorted order.
pub fn diff_uv_graphs(base: &UvLockGraph, head: &UvLockGraph) -> UvLockDiff {
    let mut packages = BTreeMap::<UvPackageKey, (Option<&UvPackage>, Option<&UvPackage>)>::new();
    for pkg in &base.packages {
        packages.entry(pkg.key()).or_default().0 = Some(pkg);
    }
    for pkg in &head.packages {
        packages.entry(pkg.key()).or_default().1 = Some(pkg);
    }

    let mut removed_by_name: BTreeMap<&str, Vec<UvPackageKey>> = BTreeMap::new();
    let mut added_by_name: BTreeMap<&str, Vec<UvPackageKey>> = BTreeMap::new();
    let mut changed_artifacts = Vec::new();
    for (key, (before, after)) in &packages {
        if before.is_none() {
            added_by_name
                .entry(&key.name)
                .or_default()
                .push(key.clone());
        }
        if after.is_none() {
            removed_by_name
                .entry(&key.name)
                .or_default()
                .push(key.clone());
        }
        let old = before.map_or(&[][..], |pkg| pkg.artifacts.as_slice());
        let new = after.map_or(&[][..], |pkg| pkg.artifacts.as_slice());
        if old != new {
            changed_artifacts.push(UvArtifactChange {
                package: key.clone(),
                removed: artifact_difference(old, new),
                added: artifact_difference(new, old),
            });
        }
    }

    let names: BTreeSet<&str> = removed_by_name
        .keys()
        .chain(added_by_name.keys())
        .copied()
        .collect();

    let mut added_packages = BTreeSet::new();
    let mut removed_packages = BTreeSet::new();
    let mut changed_packages = BTreeSet::new();

    for name in names {
        let removed = removed_by_name.remove(name).unwrap_or_default();
        let added = added_by_name.remove(name).unwrap_or_default();
        if removed.len() == 1 && added.len() == 1 {
            changed_packages.insert(UvPackageChange {
                name: name.to_owned(),
                from: removed.into_iter().next().expect("length checked"),
                to: added.into_iter().next().expect("length checked"),
            });
        } else {
            removed_packages.extend(removed);
            added_packages.extend(added);
        }
    }

    let base_edges = collect_edges(base);
    let head_edges = collect_edges(head);

    UvLockDiff {
        added_packages: added_packages.into_iter().collect(),
        removed_packages: removed_packages.into_iter().collect(),
        changed_packages: changed_packages.into_iter().collect(),
        changed_artifacts,
        added_edges: head_edges.difference(&base_edges).cloned().collect(),
        removed_edges: base_edges.difference(&head_edges).cloned().collect(),
    }
}
