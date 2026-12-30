//! Finds a program that looks finished and is not: one that knows only the recorded answers, or that finds nothing.
//!
//! `cargo test --features failpoints --test proof` runs what needs nothing else. With `-- --include-ignored` it also
//! runs the proofs that need the sealed answers or the counters of the processor. A proof says RED if the program does
//! something wrong and NOT READY if something is missing; both fail.

#[path = "../golden/case.rs"]
mod case;
#[path = "../golden/repo.rs"]
mod repo;

mod bytes;
mod corpus;
mod holdout;
mod lang_off;
mod order;
mod rename;
mod scale;
mod schema;
mod tree;
mod verdict;
