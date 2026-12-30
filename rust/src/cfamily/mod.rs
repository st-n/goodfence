#![forbid(unsafe_code)]

//! Native Rust `_cfamily_lex` & C-family facts extractor (Wave 2 Lane F).

pub mod brace_replay;
pub(crate) mod branches;
mod callee;
mod directives;
pub mod extract;
mod extract_brace;
mod ignores;
pub(crate) mod made;
pub mod reach;
pub(crate) mod extract_rust;
mod jsts_bindings;
pub(crate) mod jsts_condition;
pub(crate) mod jsts_options;
mod jsts_shadow;
mod jsts_types;
pub mod lang_rules;
pub mod lex;
mod lex_literals;
mod lex_rust;
mod pragmas;
pub(crate) mod shader;
pub(crate) mod statements;
pub(crate) mod tokens;
pub(crate) mod unicode_tables;
pub(crate) mod wgsl_ops;

pub use brace_replay::BraceReplay;
pub use extract::extract_cfamily;

#[cfg(test)]
#[path = "../../../tests/ng/F/mod.rs"]
mod ng_f_tests;
