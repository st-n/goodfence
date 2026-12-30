//! What the scanner, the resolver and the import commands of C and C++ give each other.
use crate::{
    graph::{Reference, invalid},
    resolvers::layout::LayerError,
    types::{FenceError, FenceResult},
};

/// HLSL has the same preprocessor lines, so its reader uses this scanner too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    C,
    Cpp,
    Hlsl,
}

/// One preprocessor line or module import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CppOp {
    /// `cpp-include`, `cpp-import`, `cpp-include-next`, `cpp-embed`, `cpp-header-unit`, `cpp-module-import` or
    /// `cpp-module-impl`.
    pub form: &'static str,
    pub line: u32,
    /// Characters before the operation.
    pub offset: u32,
    /// `quote`, `angle` or `none`.
    pub delimiter: &'static str,
    pub operand: String,
    pub literal: Option<String>,
    pub flags: u32,
}

impl CppOp {
    pub const EXPORTED: u32 = 1;
    pub const COMPUTED: u32 = 1 << 1;
    pub const CONDITIONAL: u32 = 1 << 2;
    pub const TRIGRAPH_UNCERTAIN: u32 = 1 << 3;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanError {
    pub cause: &'static str,
    pub line: Option<u32>,
}

/// The search profile and the position in its list of folders. `None` without profiles.
pub type Slot = Option<(String, Option<u32>)>;

/// One request with the search that led to it. `reference.unknown` stands for a miss.
#[derive(Clone, Debug)]
pub struct Candidates {
    pub reference: Reference,
    pub slot: Slot,
}

/// Receives what a walk over the includes finds.
pub trait ClosureSink {
    /// An `Err` ends the walk. An empty `rule` stands for all rules that name C and C++.
    fn error(&mut self, error: LayerError) -> FenceResult<()>;
    /// Called once for each file that is read.
    fn source(&mut self, path: &str);
    /// The requests of a file come again for each search that reaches it.
    fn found(&mut self, found: Candidates) -> FenceResult<()>;
    /// A line for the user. It changes no verdict.
    fn notice(&mut self, _text: String) {}
}

/// Counts the lookups of one run and refuses above the limit.
#[derive(Debug)]
pub struct Probes {
    pub left: u32,
}

impl Default for Probes {
    fn default() -> Self {
        Self { left: 20_000_000 }
    }
}

impl Probes {
    pub fn charge(&mut self, path: &str) -> FenceResult<()> {
        self.left = self.left.checked_sub(1).ok_or_else(|| over_limit(path, "cpp-probe-cap"))?;
        Ok(())
    }
}

/// Nobody can say what the rest of the includes would have shown, so the check refuses to decide.
pub(super) fn over_limit(path: &str, cap: &str) -> FenceError {
    invalid(format!("'{path}': {cap}"))
}
