//! Implementation of the Curve25519 elliptic curve operations for Solana syscalls.
//!
//! This crate provides the native implementations for the
//! `sol_curve_validate_point`, `sol_curve_group_op`, and
//! `sol_curve_multiscalar_mul` syscalls on the Edwards and Ristretto
//! representations of Curve25519.
//!
//! The functions in this crate are intended to be used by the Agave validator
//! client. Solana programs or other downstream projects should use the
//! `solana-curve25519` crate in the `solana-sdk` instead.
//!
//! # Supported Operations
//!
//! - **Validation**: Checks that an encoding decompresses to a point.
//! - **Group Operations**: Addition, Subtraction, Scalar Multiplication.
//! - **Multiscalar Multiplication**: Sum of the products of scalar and point pairs.
//!
//! # Encoding
//!
//! Points and scalars are 32 bytes each:
//! 1. **Edwards points** ([`PodEdwardsPoint`]): The little-endian `y` coordinate with the sign of
//!    `x` in the most significant bit. Decompression keeps the rules of `curve25519-dalek`, which
//!    are more permissive than [RFC 8032][rfc8032]: `y` is reduced modulo `p = 2^255 - 19`, so a
//!    value from `p` to `2^255 - 1` decodes like `y - p`, and the sign bit may be set when `x` is
//!    zero. There is no subgroup check, so points of small order are valid.
//! 2. **Ristretto points** ([`PodRistrettoPoint`]): The [ristretto255][rfc9496] encoding. Only
//!    canonical encodings are accepted.
//! 3. **Scalars** ([`PodScalar`]): A little-endian integer. It is canonical, and accepted, only if
//!    it is less than the order of the prime-order subgroup.
//!
//! [rfc8032]: https://www.rfc-editor.org/rfc/rfc8032
//! [rfc9496]: https://www.rfc-editor.org/rfc/rfc9496

pub use crate::{
    addition::{curve25519_edwards_addition, curve25519_ristretto_addition},
    encoding::{PodEdwardsPoint, PodRistrettoPoint, PodScalar},
    multiplication::{curve25519_edwards_multiplication, curve25519_ristretto_multiplication},
    multiscalar_multiplication::{
        curve25519_edwards_multiscalar_multiplication,
        curve25519_ristretto_multiscalar_multiplication,
    },
    subtraction::{curve25519_edwards_subtraction, curve25519_ristretto_subtraction},
    validation::{curve25519_edwards_point_validation, curve25519_ristretto_point_validation},
};

pub(crate) mod addition;
pub(crate) mod encoding;
pub(crate) mod multiplication;
pub(crate) mod multiscalar_multiplication;
pub(crate) mod subtraction;
#[cfg(test)]
pub(crate) mod test_vectors;
pub(crate) mod validation;

/// Version identifier for the syscall interface.
///
/// Modifying the behavior of syscalls is a consensus-critical operation.
/// Any change in behavior across the network without proper coordination will result
/// in a network fork.
///
/// If a change to the syscall behavior is required:
/// 1. The change must first be proposed and approved via a
///    [Solana Improvement Document (SIMD)](https://github.com/solana-foundation/solana-improvement-documents).
/// 2. Once the SIMD is accepted, a new variant should be added to this enum (e.g., `V1`).
/// 3. The implementation of every function in this crate must be scoped to handle the
///    specific logic for each version variant.
pub enum Version {
    /// The Curve25519 syscalls as activated by the `curve25519_syscall_enabled` feature.
    V0,
}
