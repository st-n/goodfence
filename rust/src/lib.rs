//! Goodfence Next-Gen native engine (`P1`: custody, zero-spawn Git, witness lease-check).

#![deny(unsafe_code)]

/// Takes the place of the one in `std`, which panics if stderr takes nothing. The exit code has to come out all the same.
macro_rules! eprintln {
    ($($text:tt)*) => { $crate::check::render::tell(&format!($($text)*)) };
}

mod cache;
pub mod cli;
pub mod custody;
pub mod failpoints;
pub mod git;
pub mod law;
pub mod lease;
pub mod sys;
pub mod types;
pub mod upgrade;
pub mod authority;
mod blake2s;
mod borders;
pub mod cfamily;
pub mod check;
pub mod facts_types;
pub(crate) mod gate_configs;
pub mod graph;
pub mod hostcfg;
pub mod hosts;
pub mod impact;
pub mod jsonsplice;
pub(crate) mod myers;
pub(crate) mod policy_values;
pub mod packed;
pub mod prepush;
pub mod pwsh;
pub mod python;
pub mod resolvers;
pub mod review;
pub mod setup;
pub mod shell;
pub mod skills;
pub mod stop;
pub mod verbs;
pub mod supervisor;
mod threads;

#[cfg(feature = "fuzzing")]
#[path = "../fuzz/surface.rs"]
pub mod fuzz_surface;
