//! Pure, deterministic settlement core for the goodfence scoreboard private inbox.
//!
//! One inbox object holds one canonical `goodfence-impact-receipt/1` and the receipt-bound GitHub OIDC token.
//! [`settle::settle`] verifies every object against the key ring and the server-recorded creation time, applies
//! the cooldown, quota, aging and scoring rules, and returns the next [`state::State`]. Nothing here reads a
//! clock, the network or a random source: all of those are passed in, so every outcome is reproducible.

#![forbid(unsafe_code)]

pub mod claims;
pub mod crypto;
pub mod encode;
pub mod export;
pub mod jwks;
pub mod jwt;
pub mod reject;
pub mod run;
pub mod receipt;
pub mod scoring;
pub mod settle;
pub mod state;
pub mod store;
pub mod timefmt;
