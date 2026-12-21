#![forbid(unsafe_code)]

//! Native Rust `_cfamily_lex` & C-family facts extractor (Wave 2 Lane F).

pub mod brace_replay;
mod callee;
mod directives;
pub mod extract;
mod extract_brace;
mod extract_rust;
mod jsts_bindings;
mod jsts_types;
pub mod lang_rules;
pub mod lex;
mod lex_literals;
mod lex_rust;
pub(crate) mod statements;
pub(crate) mod tokens;
mod unicode_tables;

pub use brace_replay::BraceReplay;
pub use extract::extract_cfamily;

#[cfg(test)]
#[path = "../../../tests/ng/F/mod.rs"]
mod ng_f_tests;
