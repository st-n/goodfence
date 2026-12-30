#![forbid(unsafe_code)]

//! Frozen Wave 2 `FileFacts` / `PaddedSource` contract (`GOODFENCE_NEXTGEN_W2_INTERFACES.md`).

use crate::packed::Tokens;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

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
    Hlsl,
    Gdshader,
}

impl LangDialect {
    /// Shaders have no tests and nothing that skips one.
    pub(crate) fn is_shader(self) -> bool {
        matches!(self, Self::Wgsl | Self::Hlsl | Self::Gdshader)
    }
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

/// A text in UTF-16, which its byte order mark tells. Compilers for C++, C# and shaders take such a file, also with a
/// broken sign in it, so nothing in it may stay unread.
pub(crate) fn from_utf16(raw: &[u8]) -> Option<Vec<u8>> {
    let unit = match raw.get(..2)? {
        b"\xff\xfe" => u16::from_le_bytes,
        b"\xfe\xff" => u16::from_be_bytes,
        _ => return None,
    };
    let (pairs, rest) = raw[2..].as_chunks::<2>();
    let mut text: String =
        char::decode_utf16(pairs.iter().map(|pair| unit(*pair))).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect();
    text.extend(rest.first().map(|_| char::REPLACEMENT_CHARACTER));
    Some(text.into_bytes())
}

/// Qt ends the names of its translations with `.ts` too. No TypeScript begins like this: `<TS>` alone could be the
/// type of a value, but no type has `version=`.
fn is_translation(raw: &[u8]) -> bool {
    let raw = raw.trim_ascii_start();
    let root = raw.strip_prefix(b"<TS").filter(|rest| rest.first().is_some_and(u8::is_ascii_whitespace));
    let attribute = |rest: &[u8]| [&b"version="[..], b"language=", b"sourcelanguage="].iter().any(|name| rest.starts_with(name));
    raw.starts_with(b"<?xml") || raw.starts_with(b"<!DOCTYPE TS") || root.is_some_and(|rest| attribute(rest.trim_ascii_start()))
}

/// The text that the reader of a source file gets. Windows line ends become `\n`, so that a checkout with them gives
/// the same facts. A lone `\r` stays: it hides code from some tools and has a rule of its own. A byte order mark goes,
/// because it is no part of the first line. Only the Python reader needs it, to know the encoding.
pub(crate) fn source_text(raw: &[u8], dialect: LangDialect) -> std::borrow::Cow<'_, [u8]> {
    if dialect != LangDialect::Python2
        && let Some(text) = from_utf16(raw)
    {
        return source_text(&text, dialect).into_owned().into();
    }
    let raw = match raw.strip_prefix(b"\xef\xbb\xbf") {
        Some(rest) if dialect != LangDialect::Python2 => rest,
        _ => raw,
    };
    if dialect == LangDialect::TypeScript && is_translation(raw) {
        return (&[][..]).into();
    }
    let mut breaks = memchr::memmem::find_iter(raw, b"\r\n").filter(|&i| i == 0 || raw[i - 1] != b'\r').peekable();
    if breaks.peek().is_none() {
        return raw.into();
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut from = 0;
    for i in breaks {
        out.extend_from_slice(&raw[from..i]);
        from = i + 1;
    }
    out.extend_from_slice(&raw[from..]);
    out.into()
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Deserialize)]
pub struct Statement {
    pub key: u64,
    pub weight: u32,
    pub tokens: Tokens,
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

/// One reading of a Rust path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Meaning {
    pub spec: String,
    /// The first name is that of a type or module in the enclosing lexical scope.
    pub is_local: bool,
}

/// Keep the four-field constructor used by graph replay. Flattening the
/// classification gives FileFacts a separate scope alongside the kind name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportKind {
    #[serde(rename = "kind")]
    pub(crate) name: String,
    #[serde(default)]
    pub scope: ImportScope,
    /// The reader cannot tell what is imported. What it found may be wrong, so a rule sees it as unresolved too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uncertain: bool,
    /// Layer spelling when it differs from the graph request (Python package or Rust use).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) argument: String,
    /// The new name that a Rust declaration gives with `as`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) alias: String,
    /// What a Rust path can say instead, where a visible declaration gives its first name to something else. Only the names
    /// of the standard crates and those of `extern crate self as` are looked up. No output shows it.
    #[serde(skip)]
    pub(crate) meanings: Vec<Meaning>,
    /// A relative Rust head names a type or module in the enclosing lexical scope.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) local_type: bool,
    /// The same two for every scope around it, also outside of its module: the names in a file that no crate mounts.
    #[serde(skip)]
    pub(crate) local_in_file: bool,
    #[serde(skip)]
    pub(crate) meanings_in_file: Vec<Meaning>,
    /// Rust graph syntax with no concrete layer import, e.g. a macro matcher.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) graph_only: bool,
    /// Byte column in Python, byte position in Rust and in scripts (normalized source).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) position: Option<u32>,
    /// Ordinal of the enclosing inline Rust module plus one. Zero is the file.
    #[serde(default, skip_serializing_if = "is_root")]
    pub(crate) region: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) paths: Vec<ModulePath>,
    /// A Rust `use` or `mod` inside a block or the body of a macro. Nothing outside of the block can take its name. No output shows it.
    #[serde(skip)]
    pub(crate) in_block: bool,
    /// A Rust `pub use`. No output shows it.
    #[serde(skip)]
    pub(crate) is_public: bool,
    /// A Rust `mod` inside a `macro_rules!` expansion body. No output shows it.
    #[serde(skip)]
    pub(crate) in_expansion: bool,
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

/// A comment, directive or attribute that silences a linter or a compiler.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreFact {
    pub line: u32,
    pub tool: String,
    /// Every code in full. None means that it silences all.
    pub codes: Vec<String>,
    /// It holds for a whole file or crate.
    pub whole: bool,
    /// It names no code or a group of codes.
    pub group: bool,
    /// Where the code begins that it silences. For a comment its own line, for an attribute what stands behind it.
    #[serde(skip)]
    pub over: u32,
    /// The first line behind the item that an attribute stands on, or behind the own line of a comment. 0 if it
    /// silences the next line that has code.
    #[serde(skip)]
    pub end: u32,
}

impl IgnoreFact {
    /// In how many ways it reaches further than one code in one place.
    pub fn reach(&self) -> u64 {
        u64::from(self.whole) + u64::from(self.group)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseErrorFact {
    pub cause: String,
    pub line: u32,
    pub rule: String,
    pub detail: String,
}

/// One declaration or request that a reader of C# or shaders found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Op {
    pub tag: &'static str,
    pub line: u32,
    /// Characters before the operation.
    pub offset: u32,
    /// As it is written.
    pub operand: String,
    pub name: Option<String>,
    pub alias: Option<String>,
    /// Names of the namespaces or modules around it, the outermost first.
    pub context: Vec<String>,
    pub flags: u32,
}

/// Each list is in the order of the file. An error keeps what stands before it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ops {
    pub declarations: Vec<Op>,
    pub requests: Vec<Op>,
    pub errors: Vec<ParseErrorFact>,
}

/// How the detail begins of a new test that is `guarded`.
pub(crate) const RUNS_ON_SOME: &str = "this test is new and runs only on some machines";

/// One test, to compare it with the same test on the target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestFact {
    pub name: String,
    pub line: u32,
    pub asserts: u32,
    pub skipped: bool,
    /// Each mark above it, or above its class, that skips it has a reason that names a reproducer.
    pub explained: bool,
    /// No reason can stand in the skip, or it stands above the class and does not count.
    pub no_reason: bool,
    /// It is left out on Windows or macOS alone.
    pub guarded: bool,
    #[serde(skip_serializing, deserialize_with = "crate::packed::hashes")]
    pub tokens: Arc<[u64]>,
    /// Hash of the exact body: its tokens with strings, and the indentation where that has a meaning. Whoever writes
    /// two bodies can make `tokens` equal, but not this.
    pub body: String,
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
    /// Every test, also one that does not run. No output shows them.
    #[serde(default, skip_serializing)]
    pub tests: Vec<TestFact>,
    /// The calls of tests whose body nobody read, because it stands in another place.
    #[serde(default, skip_serializing)]
    pub unread: Vec<u64>,
    /// The line of each mark above an explained test, one for each mark.
    #[serde(default, skip_serializing)]
    pub marks: Vec<u32>,
    /// The functions beside the tests that have asserts. Only the text of a finding names them.
    #[serde(default, skip_serializing)]
    pub helpers: Vec<String>,
    pub active_tests: u32,
    pub assert_calls: u32,
    pub gutted: Vec<GuttedHit>,
    pub active_names: Vec<(String, u32)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RustNames {
    /// The items that a module defines itself, with its region. `Trait::method` stands beside a trait, and `!` for what a
    /// macro makes that nobody has read, in the module or in the trait.
    pub items: Vec<(String, u32)>,
    /// Every word of the code beside `mod` and `pub use`, sorted, if the file passes names on.
    pub said: Vec<String>,
    /// Whether the file can take in another one beside its plain `mod` lines.
    pub is_open: bool,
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
    /// In source order. The clone score of a pair depends on which function stands first.
    pub bodies: Vec<BodyFact>,
    pub imports: Vec<ImportFact>,
    pub directives: Vec<DirectiveFact>,
    pub errors: Vec<ParseErrorFact>,
    /// What `directives` lists as suppressions, and the forms that version 1 of the policy does not count.
    #[serde(default)]
    pub ignores: Vec<IgnoreFact>,
    /// The lines of code, and how far those ignores reach that another comment ends. No output shows it.
    #[serde(skip)]
    pub reach: crate::cfamily::reach::Reach,
    /// What tells whose a name in Rust code is. No output shows it.
    #[serde(skip)]
    pub names: RustNames,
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
                Self::Shell => Core::Gdshader as u8 + 1,
                Self::PowerShell => Core::Gdshader as u8 + 2,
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
        /// Those of its lines that have more than the skip.
        pub shared: Vec<u32>,
    }
    impl DirectiveFact {
        /// An edit on a shared line makes no new skip.
        pub fn leave_shared_lines(&mut self) {
            if !self.shared.is_empty() {
                self.lines.retain(|line| !self.shared.contains(line));
                // Without any line the whole span counts. No file has this one.
                self.lines.is_empty().then(|| self.lines.push(0));
            }
        }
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

    /// For each token of a line a hash of the ones in front of it. A condition there belongs to a skip.
    pub(crate) fn leads<'a>(line: impl Iterator<Item = &'a str>) -> Vec<String> {
        let mut before = String::new();
        let lead = |raw: &str| {
            let mut h = blake3::Hasher::new();
            h.update(before.as_bytes()).update(b"\0").update(raw.as_bytes());
            std::mem::replace(&mut before, h.finalize().to_hex().to_string())
        };
        line.map(lead).collect()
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
        /// The classes that name a class as their base, under that name: it can stand for many classes.
        heirs: BTreeMap<String, Vec<Id>>,
        meta: BTreeMap<Id, (String, bool)>,
        marks: BTreeSet<usize>,
        wide_class: BTreeMap<usize, Id>,
        module_uncond: BTreeSet<usize>,
        budget: std::cell::Cell<usize>,
        whole: std::cell::OnceCell<Id>,
    }
    /// How many covered declarations the skips of one file list one by one.
    const LISTED_DECLARATIONS: usize = 1 << 16;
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
            let mut heirs: BTreeMap<String, Vec<Id>> = BTreeMap::new();
            for (sub_idx, bases) in self.class_bases {
                let Some(&(sub_id, true)) = scopes.get(&sub_idx) else {
                    continue;
                };
                for bname in bases {
                    heirs.entry(bname).or_default().push(sub_id);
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
                heirs,
                meta,
                marks: self.marks,
                wide_class,
                module_uncond: self.module_uncond,
                budget: std::cell::Cell::new(LISTED_DECLARATIONS),
                whole: std::cell::OnceCell::new(),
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

        /// The name of a group and the classes that have it as their base.
        fn heirs(&self, id: Id) -> Option<(&str, &[Id])> {
            let (name, group) = self.meta.get(&id)?;
            let heirs = self.heirs.get(name).filter(|_| *group)?;
            Some((name, heirs))
        }

        /// The declarations below an owner, or none once the file has asked for too many of them.
        fn descendants(&self, owner: Id) -> Option<Vec<Id>> {
            let mut out = vec![];
            let mut pending = vec![owner];
            let mut visited = BTreeSet::new();
            while let Some(parent) = pending.pop() {
                if !visited.insert(parent) {
                    continue;
                }
                let heirs = self.heirs(parent).map_or(&[][..], |(_, heirs)| heirs);
                let heirs = heirs.iter().filter(|&&id| id != parent).map(|&id| (id, true));
                for (id, nested) in self.members.get(&parent).into_iter().flatten().copied().chain(heirs) {
                    let left = self.budget.get().checked_sub(1)?;
                    self.budget.set(left);
                    out.push(id);
                    if nested {
                        pending.push(id);
                    }
                }
            }
            Some(out)
        }

        /// One key for all declarations of the file. Any change to them changes it, so a skip in
        /// such a file counts as new more often, never less.
        fn whole_file(&self) -> &Id {
            self.whole.get_or_init(|| {
                let mut h = blake3::Hasher::new();
                for (owner, members) in &self.members {
                    h.update(owner).update(&(members.len() as u64).to_be_bytes());
                    for (id, nested) in members {
                        h.update(id).update(&[u8::from(*nested)]);
                    }
                }
                for (name, heirs) in &self.heirs {
                    h.update(&(name.len() as u64).to_be_bytes()).update(name.as_bytes());
                    h.update(&(heirs.len() as u64).to_be_bytes()).update(heirs.as_flattened());
                }
                *h.finalize().as_bytes()
            })
        }

        fn covered_key(digest: &blake3::Hash, covered: &Id) -> String {
            let mut member = blake3::Hasher::new();
            member.update(digest.as_bytes()).update(covered);
            member.finalize().to_hex().to_string()
        }

        pub fn identity<'a>(&self, i: usize, mode: BindMode, span: impl Iterator<Item = &'a str>) -> Vec<String> {
            let (owner, group) = self.resolve(i, mode);
            let digest = self.span_digest(owner, span);
            let mut keys = vec![digest.to_hex().to_string()];
            if group {
                // Account for each covered declaration, allowing pure removals.
                match self.descendants(owner) {
                    Some(ids) => keys.extend(ids.iter().map(|id| Self::covered_key(&digest, id))),
                    None => keys.push(Self::covered_key(&digest, self.whole_file())),
                }
            }
            keys
        }

        pub fn exempt_group_identity<'a>(
            &self,
            i: usize,
            mode: BindMode,
            span: impl Iterator<Item = &'a str>,
        ) -> Vec<String> {
            let (owner, group) = self.resolve(i, mode);
            let digest = self.span_digest(owner, span);
            let mut keys = vec![digest.to_hex().to_string()];
            if !group {
                return keys;
            }
            match self.descendants(owner) {
                Some(ids) => {
                    for id in ids {
                        if let Some((name, is_group)) = self.meta.get(&id) {
                            keys.push(format!("{}\t{}", Self::covered_key(&digest, &id), member_sig(name, *is_group)));
                        }
                    }
                }
                None => keys.push(Self::covered_key(&digest, self.whole_file())),
            }
            keys
        }

        pub fn active_signatures(&self, directives: &[(usize, BindMode)]) -> Vec<String> {
            let mut covered = BTreeSet::new();
            let mut expanded = BTreeSet::new();
            let mut inherited = BTreeSet::new();
            for &(i, mode) in directives {
                let (owner, group) = self.resolve(i, mode);
                covered.insert(owner);
                let mut pending = if group { vec![owner] } else { vec![] };
                while let Some(parent) = pending.pop() {
                    if !expanded.insert(parent) {
                        continue;
                    }
                    if let Some((name, heirs)) = self.heirs(parent)
                        && inherited.insert(name)
                    {
                        covered.extend(heirs);
                        pending.extend(heirs);
                    }
                    for &(id, nested) in self.members.get(&parent).into_iter().flatten() {
                        covered.insert(id);
                        if nested {
                            pending.push(id);
                        }
                    }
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

/// Lines of a file as an editor shows them: LF, CRLF and a CR alone each end one.
pub fn count_lines(raw: &[u8]) -> u32 {
    let ends = raw.iter().enumerate().filter(|&(i, &b)| b == b'\n' || b == b'\r' && raw.get(i + 1) != Some(&b'\n')).count();
    ends as u32 + u32::from(raw.last().is_some_and(|b| !matches!(b, b'\n' | b'\r')))
}
