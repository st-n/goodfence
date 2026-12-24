#![forbid(unsafe_code)]
//! Checker supervision and shared verdict contracts.

pub mod contract;
mod process;
mod runtime;

pub use runtime::*;
