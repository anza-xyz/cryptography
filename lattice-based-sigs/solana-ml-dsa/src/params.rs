//! The three parameter sets of FIPS 204 (Table 1).

use crate::{
    field::Q,
    poly::{Poly, PolyArray},
    sparse::{Table, TableArray},
};

/// A fixed-length byte string: an encoded key or signature.
pub trait ByteArray: Copy + AsRef<[u8]> + AsMut<[u8]> + core::fmt::Debug + Eq + sealed::Sealed {
    const LEN: usize;
    fn zeroed() -> Self;
}

impl<const LEN: usize> sealed::Sealed for [u8; LEN] {}

impl<const LEN: usize> ByteArray for [u8; LEN] {
    const LEN: usize = LEN;
    fn zeroed() -> Self {
        [0; LEN]
    }
}

mod sealed {
    pub trait Sealed {}
}

/// An ML-DSA parameter set. Implemented by [`MlDsa44`], [`MlDsa65`] and [`MlDsa87`] only.
pub trait ParameterSet: sealed::Sealed + 'static {
    /// Rows of the matrix `A`.
    const K: usize;
    /// Columns of the matrix `A`.
    const L: usize;
    /// Bound on the secret key coefficients.
    const ETA: i32;
    /// Number of nonzero coefficients of the challenge.
    const TAU: usize;
    /// `log2` of the bound on the mask coefficients.
    const GAMMA1_BITS: u32;
    /// Low-order rounding range.
    const GAMMA2: i32;
    /// Maximum number of ones in the hint.
    const OMEGA: usize;
    /// Length of the commitment hash in bytes (`lambda / 4`).
    const C_TILDE_LEN: usize;

    #[doc(hidden)]
    const BETA: i32 = Self::TAU as i32 * Self::ETA;
    #[doc(hidden)]
    const GAMMA1: i32 = 1 << Self::GAMMA1_BITS;

    #[doc(hidden)]
    type VecK: PolyArray;
    #[doc(hidden)]
    type VecL: PolyArray;
    #[doc(hidden)]
    type Matrix: PolyArray;
    #[doc(hidden)]
    type SecretK: TableArray;
    #[doc(hidden)]
    type SecretL: TableArray;

    /// An encoded verifying (public) key.
    type VerifyingKeyBytes: ByteArray;
    /// An encoded signing (private) key.
    type SigningKeyBytes: ByteArray;
    /// An encoded signature.
    type Signature: ByteArray;
}

macro_rules! parameter_set {
    ($name:ident, $doc:literal, k: $k:literal, l: $l:literal, eta: $eta:literal, tau: $tau:literal,
     gamma1_bits: $g1:literal, gamma2_div: $g2:literal, omega: $omega:literal, c_tilde: $c:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name;

        impl sealed::Sealed for $name {}

        impl ParameterSet for $name {
            const K: usize = $k;
            const L: usize = $l;
            const ETA: i32 = $eta;
            const TAU: usize = $tau;
            const GAMMA1_BITS: u32 = $g1;
            const GAMMA2: i32 = (Q - 1) / $g2;
            const OMEGA: usize = $omega;
            const C_TILDE_LEN: usize = $c;
            type VecK = [Poly; $k];
            type VecL = [Poly; $l];
            type Matrix = [Poly; $k * $l];
            type SecretK = [Table; $k];
            type SecretL = [Table; $l];
            type VerifyingKeyBytes = [u8; 32 + $k * 320];
            type SigningKeyBytes = [u8; 32 + 32 + 64 + ($k + $l) * 32 * (if $eta == 2 { 3 } else { 4 }) + $k * 32 * 13];
            type Signature = [u8; $c + $l * 32 * ($g1 + 1) + $omega + $k];
        }
    };
}

parameter_set!(MlDsa44, "ML-DSA-44 (security category 2).",
    k: 4, l: 4, eta: 2, tau: 39, gamma1_bits: 17, gamma2_div: 88, omega: 80, c_tilde: 32);
parameter_set!(MlDsa65, "ML-DSA-65 (security category 3).",
    k: 6, l: 5, eta: 4, tau: 49, gamma1_bits: 19, gamma2_div: 32, omega: 55, c_tilde: 48);
parameter_set!(MlDsa87, "ML-DSA-87 (security category 5).",
    k: 8, l: 7, eta: 2, tau: 60, gamma1_bits: 19, gamma2_div: 32, omega: 75, c_tilde: 64);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_sizes() {
        fn sizes<P: ParameterSet>() -> [usize; 3] {
            [P::VerifyingKeyBytes::LEN, P::SigningKeyBytes::LEN, P::Signature::LEN]
        }
        assert_eq!(sizes::<MlDsa44>(), [1312, 2560, 2420]);
        assert_eq!(sizes::<MlDsa65>(), [1952, 4032, 3309]);
        assert_eq!(sizes::<MlDsa87>(), [2592, 4896, 4627]);
    }
}
