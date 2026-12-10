//! FROST-style threshold ML-DSA producing standard FIPS 204 signatures.
//!
//! Implements the scheme of Celi, del Pino, Espitau, Niot and Prest,
//! "Efficient Threshold ML-DSA" (ePrint 2026/013): short replicated secret
//! sharing, per-party hyperball rejection sampling, `K` parallel repetitions
//! and a public combiner. Signatures verify under any ML-DSA implementation.
//!
//! The protocol is exposed through [`solana_tsig_core::ThresholdScheme`]; see [`MlDsaFrost`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
mod codec;
mod ct_float;
pub mod dkg;
pub mod hyperball;
pub mod keys;
pub mod message;
pub mod model;
pub mod params;
mod presets;
pub mod rss;
pub mod scheme;
pub mod verify;

pub use keys::{KeyShare, PublicKey, dealer_keygen};
pub use message::Message;
pub use params::ThresholdParams;
pub use scheme::{Commit, MlDsaFrost, Response, Reveal, Signature};
