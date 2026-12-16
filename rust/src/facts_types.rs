#![forbid(unsafe_code)]

//! Frozen Wave 2 `FileFacts` / `PaddedSource` contract (`GOODFENCE_NEXTGEN_W2_INTERFACES.md`).

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LangDialect {
    Python2,
    Rust,
    Wgsl,
    C,
    Cpp,
    CSharp,
    Swift,
    Kotlin,
    JavaScript,
    TypeScript,
    Tsx,
    Jsx,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileRole {
    Production,
    Test,
    Manifest,
    Generated,
    Vendor,
    Policy,
}

/// Worker-local padded source view: `data` is the exact logical slice, backed by
/// `padded` containing at least 32 trailing zero bytes for branchless SIMD/memchr scans.
pub struct PaddedSource<'a> {
    pub raw_path: &'a str,
    pub dialect: LangDialect,
    pub role: FileRole,
    pub data: &'a [u8],
    pub padded: &'a [u8],
}

impl<'a> PaddedSource<'a> {
    pub fn from_vec(raw_path: &'a str, dialect: LangDialect, role: FileRole, buf: &'a mut Vec<u8>) -> Self {
        let len = buf.len();
        buf.resize(len + 32, 0);
        let padded = &buf[..len + 32];
        let data = &padded[..len];
        Self { raw_path, dialect, role, data, padded }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Deserialize)]
pub struct Statement {
    pub key: u64,
    pub weight: u32,
    pub tokens: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyFact {
    pub symbol: String,
    pub start_line: u32,
    pub end_line: u32,
    pub statement_count: u32,
    pub body_tokens: u32,
    pub clone_weight: u32,
    pub body_digest: String,
    pub seed_hashes: Vec<u64>,
    /// In-memory alignment input. Neither the wire schema nor replay records carry it.
    #[serde(skip)]
    pub statements: Vec<Statement>,
}

/// Only module/class imports contribute to the production dependency graph.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImportScope {
    #[default]
    Module,
    Function,
    TypeChecking,
    Test,
    Dynamic,
    FromList,
    Computed,
    Include,
    UnknownFromList,
    LayerOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ModulePath {
    pub path: String,
    pub conditional: bool,
}

/// Keep the four-field constructor used by graph replay. Flattening the
/// classification gives FileFacts a separate scope alongside the kind name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportKind {
    #[serde(rename = "kind")]
    pub(crate) name: String,
    #[serde(default)]
    pub scope: ImportScope,
    /// Layer spelling when it differs from the graph request (Python package or Rust use).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) argument: String,
    /// The leading Rust identifier is bound by a visible extern crate self declaration.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) self_alias: bool,
    /// A relative Rust head names a type or module in the enclosing lexical scope.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) local_type: bool,
    /// Rust graph syntax with no concrete layer import, e.g. a macro matcher.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) graph_only: bool,
    /// Byte column in Python, byte position in Rust (normalized source).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) position: Option<u32>,
    /// Ordinal of the enclosing inline Rust module plus one. Zero is the file.
    #[serde(default, skip_serializing_if = "is_root")]
    pub(crate) region: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) paths: Vec<ModulePath>,
}

fn is_root(region: &u32) -> bool {
    *region == 0
}

impl From<&str> for ImportKind {
    fn from(name: &str) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }
}

impl ImportKind {
    pub fn as_str(&self) -> &str {
        &self.name
    }
}

impl PartialEq<&str> for ImportKind {
    fn eq(&self, name: &&str) -> bool {
        self.name == *name
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportFact {
    pub raw_spec: String,
    #[serde(flatten)]
    pub kind: ImportKind,
    pub line: u32,
    pub is_type_only: bool,
}

impl ImportFact {
    pub fn scope(&self) -> ImportScope {
        self.kind.scope
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectiveFact {
    pub kind: String,
    pub rule: String,
    pub line: u32,
    #[serde(default, skip_serializing_if = "is_root")]
    pub end_line: u32,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseErrorFact {
    pub cause: String,
    pub line: u32,
    pub rule: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFacts {
    pub raw_path: String,
    pub content_sha256: String,
    pub dialect: LangDialect,
    pub role: FileRole,
    pub decode_mode: String,
    pub line_count: u32,
    pub token_count: u32,
    pub bodies: Vec<BodyFact>,
    pub imports: Vec<ImportFact>,
    pub directives: Vec<DirectiveFact>,
    pub errors: Vec<ParseErrorFact>,
}

impl BodyFact {
    pub(crate) fn valid_stream(&self, statements: &[Statement]) -> bool {
        statements.len() == self.statement_count as usize
            && statements.iter().map(|s| s.key).eq(self.seed_hashes.iter().copied())
            && statements.iter().all(|s| !s.tokens.is_empty())
            && statements.iter().map(|s| u64::from(s.weight)).sum::<u64>() == u64::from(self.clone_weight)
    }
}
