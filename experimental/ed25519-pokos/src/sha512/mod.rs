//! Internal AIR and proof helpers for the `ed25519-pokos` seed-chain statement.
//!
//! The active proof path is the dedicated private seed-chain construction used to prove:
//! - `commit_of_seed = SHA512(domain_commit || seed)`
//! - `public_key     = clamp(SHA512(seed)[0..32]) · B`
//!
//! [`Sha512Circuit`] and the AIR submodules provide the trace-generation and
//! constraint machinery; [`private_seed_chain`] wires them into the Plonky3
//! prover and verifier.

mod air;
mod circuit;
mod constants;
mod ops;
mod private_seed_chain;
mod proof_api;
mod trace;

pub(crate) use air::{AIR_WIDTH, SCALAR_MUL_ROWS, SEGMENT_ROWS};
pub use circuit::Sha512Circuit;
pub use constants::INITIAL_STATE;
pub(crate) use private_seed_chain::{prove_seed_chain, verify_seed_chain};
pub(crate) use proof_api::ProofSettings;
