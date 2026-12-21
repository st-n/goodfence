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
pub struct GuttedHit {
    pub fn_name: String,
    pub kind: String,
    pub line: u32,
    pub snippet: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skipped: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestIntegrityFacts {
    pub active_tests: u32,
    pub assert_calls: u32,
    pub gutted: Vec<GuttedHit>,
    pub active_names: Vec<(String, u32)>,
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
    #[serde(default)]
    pub test_integrity: TestIntegrityFacts,
}

impl BodyFact {
    pub(crate) fn valid_stream(&self, statements: &[Statement]) -> bool {
        statements.len() == self.statement_count as usize
            && statements.iter().map(|s| s.key).eq(self.seed_hashes.iter().copied())
            && statements.iter().all(|s| !s.tokens.is_empty())
            && statements.iter().map(|s| u64::from(s.weight)).sum::<u64>() == u64::from(self.clone_weight)
    }
}

/// The extraction ABI has a closed C-family dispatch. Snapshot inputs also
/// include policy-dependent scanners, which must never enter the blob cache.
pub mod snapshot {
    use super::LangDialect as Core;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum LangDialect {
        Source(Core),
        Shell,
        PowerShell,
    }
    impl From<Core> for LangDialect {
        fn from(d: Core) -> Self {
            Self::Source(d)
        }
    }
    impl LangDialect {
        pub fn tag(self) -> u8 {
            match self {
                Self::Source(d) => d as u8,
                Self::Shell => Core::Jsx as u8 + 1,
                Self::PowerShell => Core::Jsx as u8 + 2,
            }
        }
        pub fn script(self) -> Option<&'static str> {
            match self {
                Self::Shell => Some("shell"),
                Self::PowerShell => Some("powershell"),
                Self::Source(_) => None,
            }
        }
    }
    /// Internal, per-hit metadata. The raw extractor's label/snippet stays
    /// separate from the multiset identity and the sparse directive lines.
    #[derive(Debug, Default, Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct DirectiveFact {
        pub reproducer: bool,
        pub identity: Vec<String>,
        pub lines: Vec<u32>,
    }
    impl DirectiveFact {
        // Only the snapshot adapter writes this private frame. Raw extractors
        // always start their detail with a fixed, non-NUL diagnostic label.
        pub fn attach(&self, raw: &mut super::DirectiveFact) {
            let frame = serde_json::to_string(self).expect("plain directive fields");
            raw.detail = format!("\0{frame}\0{}", raw.detail);
        }
        pub fn split(raw: &super::DirectiveFact) -> (&str, &str) {
            raw.detail
                .strip_prefix('\0')
                .and_then(|s| s.split_once('\0'))
                .unwrap_or(("", &raw.detail))
        }
        pub fn read(raw: &super::DirectiveFact) -> Self {
            serde_json::from_str(Self::split(raw).0).unwrap_or_else(|_| Self {
                identity: vec![String::new()],
                ..Self::default()
            })
        }
    }

    use std::collections::{BTreeMap, BTreeSet};
    type Id = [u8; 32];

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum BindMode {
        Enclosing,
        NextDecl,
        EnclosingAttr,
        EnclosingClass,
    }

    pub(crate) fn member_sig(name: &str, group: bool) -> String {
        let mut h = blake3::Hasher::new();
        h.update(&[u8::from(group)]);
        h.update(name.as_bytes());
        h.finalize().to_hex().to_string()
    }

    // Use indices into already lexed code. No scope identity depends on a
    // line number, token offset or the contents of an assertion.
    #[derive(Default)]
    pub(crate) struct Declarations {
        pub entries: BTreeMap<usize, (usize, String, bool)>,
        pub marks: BTreeSet<usize>,
        pub class_bases: BTreeMap<usize, Vec<String>>,
        pub setup_class: BTreeMap<usize, usize>,
        pub module_uncond: BTreeSet<usize>,
    }
    pub(crate) struct Bindings {
        owners: Vec<(Id, bool)>,
        scopes: BTreeMap<usize, (Id, bool)>,
        members: BTreeMap<Id, Vec<(Id, bool)>>,
        meta: BTreeMap<Id, (String, bool)>,
        marks: BTreeSet<usize>,
        wide_class: BTreeMap<usize, Id>,
        module_uncond: BTreeSet<usize>,
    }
    impl Declarations {
        pub fn bind(self, n: usize) -> Bindings {
            let mut owners = Vec::with_capacity(n);
            let mut scopes = BTreeMap::new();
            let mut members: BTreeMap<Id, Vec<(Id, bool)>> = BTreeMap::new();
            let mut meta: BTreeMap<Id, (String, bool)> = BTreeMap::new();
            let mut stack: Vec<(usize, Id, bool)> = vec![];
            for i in 0..n {
                while stack.last().is_some_and(|(end, _, _)| *end <= i) {
                    stack.pop();
                }
                let (owner, owner_group) = stack.last().map_or(([0; 32], true), |e| (e.1, e.2));
                owners.push((owner, owner_group));
                if let Some((end, name, group)) = self.entries.get(&i) {
                    let mut h = blake3::Hasher::new();
                    h.update(&owner).update(name.as_bytes());
                    let id = *h.finalize().as_bytes();
                    members.entry(owner).or_default().push((id, *group));
                    meta.insert(id, (name.clone(), *group));
                    scopes.insert(i, (id, *group));
                    stack.push((*end, id, *group));
                }
            }
            for (sub_idx, bases) in self.class_bases {
                let Some(&(sub_id, true)) = scopes.get(&sub_idx) else {
                    continue;
                };
                for bname in bases {
                    for (&base_id, (name, is_group)) in &meta {
                        if *is_group && *name == bname && base_id != sub_id {
                            members.entry(base_id).or_default().push((sub_id, true));
                        }
                    }
                }
            }
            let wide_class = self
                .setup_class
                .into_iter()
                .filter_map(|(tok_idx, cls_idx)| {
                    scopes.get(&cls_idx).map(|&(cls_id, _)| (tok_idx, cls_id))
                })
                .collect();
            Bindings {
                owners,
                scopes,
                members,
                meta,
                marks: self.marks,
                wide_class,
                module_uncond: self.module_uncond,
            }
        }
    }
    impl Bindings {
        pub fn is_setup_class(&self, i: usize) -> bool {
            self.wide_class.contains_key(&i)
        }

        pub fn is_module_uncond(&self, i: usize) -> bool {
            self.module_uncond.contains(&i)
        }

        pub fn resolve(&self, i: usize, mode: BindMode) -> (Id, bool) {
            if mode == BindMode::EnclosingClass
                && let Some(&cls_id) = self.wide_class.get(&i)
            {
                return (cls_id, true);
            }
            let (mut owner, owner_group) = self.owners[i];
            let mut group = self.marks.contains(&i);
            if !group {
                match mode {
                    BindMode::EnclosingAttr => group = owner_group,
                    BindMode::NextDecl => {
                        if let Some((_, &target)) = self.scopes.range(i..).next() {
                            (owner, group) = target;
                        }
                    }
                    BindMode::Enclosing => {
                        if let Some(&target) = self.scopes.get(&i) {
                            (owner, group) = target;
                        }
                    }
                    BindMode::EnclosingClass => {}
                }
            }
            (owner, group)
        }

        fn span_digest<'a>(&self, owner: Id, span: impl Iterator<Item = &'a str>) -> blake3::Hash {
            let mut h = blake3::Hasher::new();
            h.update(&owner);
            for word in span {
                h.update(&(word.len() as u64).to_be_bytes()).update(word.as_bytes());
            }
            h.finalize()
        }

        fn descendants(&self, owner: Id) -> Vec<Id> {
            let mut out = vec![];
            let mut pending = vec![owner];
            let mut visited = BTreeSet::new();
            while let Some(parent) = pending.pop() {
                if !visited.insert(parent) {
                    continue;
                }
                for &(id, nested) in self.members.get(&parent).into_iter().flatten() {
                    out.push(id);
                    if nested {
                        pending.push(id);
                    }
                }
            }
            out
        }

        pub fn identity<'a>(&self, i: usize, mode: BindMode, span: impl Iterator<Item = &'a str>) -> Vec<String> {
            let (owner, group) = self.resolve(i, mode);
            let digest = self.span_digest(owner, span);
            let mut keys = vec![digest.to_hex().to_string()];
            if group {
                // Account for each covered declaration, allowing pure removals.
                for id in self.descendants(owner) {
                    let mut member = blake3::Hasher::new();
                    member.update(digest.as_bytes()).update(&id);
                    keys.push(member.finalize().to_hex().to_string());
                }
            }
            keys
        }

        pub fn exempt_group_identity<'a>(
            &self,
            i: usize,
            mode: BindMode,
            span: impl Iterator<Item = &'a str>,
        ) -> Option<Vec<String>> {
            let (owner, group) = self.resolve(i, mode);
            if !group {
                return None;
            }
            let digest = self.span_digest(owner, span);
            let mut keys = vec![digest.to_hex().to_string()];
            for id in self.descendants(owner) {
                let mut member = blake3::Hasher::new();
                member.update(digest.as_bytes()).update(&id);
                let cov = member.finalize().to_hex().to_string();
                if let Some((name, is_group)) = self.meta.get(&id) {
                    keys.push(format!("{cov}\t{}", member_sig(name, *is_group)));
                }
            }
            Some(keys)
        }

        pub fn active_signatures(&self, directives: &[(usize, BindMode)]) -> Vec<String> {
            let mut covered = BTreeSet::new();
            for &(i, mode) in directives {
                let (owner, group) = self.resolve(i, mode);
                covered.insert(owner);
                if group {
                    covered.extend(self.descendants(owner));
                }
            }
            let mut sigs = BTreeSet::new();
            for (id, (name, group)) in &self.meta {
                if !covered.contains(id) {
                    sigs.insert(member_sig(name, *group));
                }
            }
            sigs.into_iter().collect()
        }
    }
}
