//! Reference SHA-512 compression.  It computes the witness that the AIR lays out.

mod circuit;
pub(crate) mod constants;
pub(crate) mod ops;
pub(crate) mod trace;

pub(crate) use circuit::Sha512Circuit;
pub(crate) use constants::INITIAL_STATE;
