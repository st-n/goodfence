//! Goodfence Next-Gen native engine (`P1`: custody, zero-spawn Git, witness lease-check).

#![deny(unsafe_code)]

mod cache;
pub mod cli;
pub mod custody;
pub mod failpoints;
pub mod git;
pub mod lease;
pub mod lockfiles;
pub mod sys;
pub mod types;
pub mod upgrade;
pub mod authority;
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
pub mod prepush;
pub mod pwsh;
pub mod python;
pub mod resolvers;
pub mod setup;
pub mod shell;
pub mod skills;
pub mod stop;
pub mod verbs;
#[path = "supervisor/runtime.rs"]
pub mod supervisor;
