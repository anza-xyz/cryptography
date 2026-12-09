//! XMSS-style stateful hash-based signatures, generic over the hash function.
//!
//! The crate implements the generalized XMSS construction of Drake,
//! Khovratovich, Kudinov and Wagner, "Hash-Based Multi-Signatures for
//! Post-Quantum Ethereum" (<https://eprint.iacr.org/2025/055>). A scheme is
//! assembled from two parts:
//!
//! - a [`hash::TweakableHash`], which makes every hash call of the scheme.
//!   [`hash::DigestHash`] builds one from any [`digest::Digest`].
//! - an [`encoding::Encoding`], which decides what a one-time signature
//!   reveals for a message. [`encoding::Checksum`] is the classic Winternitz
//!   encoding and [`encoding::TargetSum`] the target sum variant.
//!
//! On top of these, [`wots`] has the one-time signature and [`merkle`] the
//! tree that joins one-time keys under a root. The two schemes are:
//!
//! - [`xmss`], the classic scheme with a counter of used one-time keys.
//! - [`ax`], the scheme of the Alpenglow paper, where the slot and the kind of
//!   a message select the one-time key.
//!
//! # Security
//!
//! These are stateful schemes. A one-time key that signs two different
//! messages lets anyone forge signatures under it. The scheme modules say
//! what they track and what is left to the caller.
//!
//! Secret values are only ever inputs to the hash function. Signing time
//! depends on the message and on the signing randomness, which the signature
//! reveals.
//!
//! # Status
//!
//! The crate does not interoperate with RFC 8391 or NIST SP 800-208. The
//! byte formats of [`ax`] are not final.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod ax;
pub mod encoding;
mod error;
pub mod hash;
pub mod merkle;
pub mod wots;
pub mod xmss;

pub use error::Error;

#[cfg(all(doctest, feature = "alloc"))]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
