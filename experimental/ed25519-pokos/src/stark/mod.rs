//! The STARK that proves the seed chain:
//! - `commit_of_seed = SHA512(domain_commit || seed)`
//! - `public_key     = clamp(SHA512(seed)[0..32]) · B`
//!
//! [`sha512`] computes the witness of a SHA-512 compression, [`air`] lays the witness out
//! as a trace and constrains it, [`config`] fixes the Plonky3 configuration, and
//! [`proof`] runs the prover and the verifier.  [`encoding`] turns a proof into bytes.

mod air;
mod config;
mod encoding;
mod proof;
mod sha512;

pub(crate) use air::seed_chain_periodic_columns;
pub use air::{TRACE_COLS, TRACE_ROWS};
pub(crate) use proof::{prove_seed_chain, verify_seed_chain};
