#![forbid(unsafe_code)]
//! Checker supervision and shared verdict contracts.

pub mod contract;
pub(crate) mod foreign;
pub(crate) mod process;
mod runtime;
pub(crate) mod verdict;

pub use runtime::*;
